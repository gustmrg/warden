package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/url"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"warden/api/internal/crypto"
	"warden/api/internal/sources"
	"warden/api/internal/store"
	"warden/api/internal/store/sqlc"
)

type ProjectAlertInput struct {
	ProjectID      uuid.UUID
	OrganizationID uuid.UUID
	ProjectName    string
	IsOnboarding   bool
	Counts         SeverityCounts
	NewFindings    []AlertFinding
}

type Service struct {
	store        *store.Store
	secrets      *crypto.SecretBox
	publicWebURL string
	providers    map[sqlc.ChannelType]Provider
	logger       *slog.Logger
}

func NewService(st *store.Store, secrets *crypto.SecretBox, publicWebURL string, discord Provider, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		store:        st,
		secrets:      secrets,
		publicWebURL: publicWebURL,
		providers: map[sqlc.ChannelType]Provider{
			sqlc.ChannelTypeDiscord: discord,
		},
		logger: logger,
	}
}

func (s *Service) Provider(t sqlc.ChannelType) (Provider, bool) {
	p, ok := s.providers[t]
	return p, ok
}

func (s *Service) webURL(path string) *string {
	if s.publicWebURL == "" {
		return nil
	}
	base, err := url.Parse(s.publicWebURL)
	if err != nil {
		return nil
	}
	ref, err := url.Parse(path)
	if err != nil {
		return nil
	}
	full := base.ResolveReference(ref).String()
	return &full
}

func severityRank(sev sources.Severity) int {
	switch sev {
	case sources.SeverityCritical:
		return 4
	case sources.SeverityHigh:
		return 3
	case sources.SeverityMedium:
		return 2
	case sources.SeverityLow:
		return 1
	default:
		return 0
	}
}

func ruleMatches(rule sqlc.ListAlertRulesForProjectOrOrgRow, f AlertFinding) bool {
	if f.IsDev && !rule.IncludeDev {
		return false
	}
	if f.InKEV && rule.IncludeKev {
		return true
	}
	return severityRank(f.Severity) >= severityRank(sources.Severity(rule.MinSeverity))
}

func (s *Service) buildMessage(input ProjectAlertInput, rules []sqlc.ListAlertRulesForProjectOrOrgRow) *AlertMessage {
	proj := &AlertProject{
		Name: input.ProjectName,
		URL:  s.webURL("/projects/" + input.ProjectID.String()),
	}

	if input.IsOnboarding {
		for _, r := range rules {
			if r.NotifyOnboarding {
				counts := input.Counts
				return &AlertMessage{Kind: "onboarding", Project: proj, Counts: &counts}
			}
		}
		return nil
	}

	matched := make([]AlertFinding, 0)
	for _, f := range input.NewFindings {
		for _, r := range rules {
			if ruleMatches(r, f) {
				fCopy := f
				fCopy.URL = s.webURL("/vulnerabilities/" + f.FindingID)
				matched = append(matched, fCopy)
				break
			}
		}
	}
	if len(matched) == 0 {
		return nil
	}

	slices.SortFunc(matched, func(a, b AlertFinding) int {
		if a.InKEV != b.InKEV {
			if a.InKEV {
				return -1
			}
			return 1
		}
		return severityRank(b.Severity) - severityRank(a.Severity)
	})

	return &AlertMessage{Kind: "new_findings", Project: proj, Findings: matched}
}

// EnqueueProjectAlerts grava entregas pendentes dentro da mesma transação da avaliação.
func (s *Service) EnqueueProjectAlerts(ctx context.Context, q *sqlc.Queries, input ProjectAlertInput) error {
	pid := input.ProjectID
	rows, err := q.ListAlertRulesForProjectOrOrg(ctx, sqlc.ListAlertRulesForProjectOrOrgParams{
		OrganizationID: input.OrganizationID,
		ProjectID:      &pid,
	})
	if err != nil {
		return err
	}

	// Regras do projeto sobrescrevem as da organização.
	projectRows := make([]sqlc.ListAlertRulesForProjectOrOrgRow, 0)
	for _, r := range rows {
		if r.RuleProjectID != nil && *r.RuleProjectID == input.ProjectID {
			projectRows = append(projectRows, r)
		}
	}
	activeRows := rows
	if len(projectRows) > 0 {
		activeRows = projectRows
	}

	// Agrupa por canal mantendo ordem estável.
	byChannel := make(map[uuid.UUID][]sqlc.ListAlertRulesForProjectOrOrgRow)
	channelOrder := make([]uuid.UUID, 0)
	for _, r := range activeRows {
		if _, ok := byChannel[r.ChannelID]; !ok {
			channelOrder = append(channelOrder, r.ChannelID)
		}
		byChannel[r.ChannelID] = append(byChannel[r.ChannelID], r)
	}

	for _, chID := range channelOrder {
		msg := s.buildMessage(input, byChannel[chID])
		if msg == nil {
			continue
		}
		raw, err := json.Marshal(msg)
		if err != nil {
			return err
		}
		if err := q.InsertAlertDelivery(ctx, sqlc.InsertAlertDeliveryParams{
			ChannelID: chID,
			ProjectID: input.ProjectID,
			Message:   raw,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) SendToChannel(ctx context.Context, channelType sqlc.ChannelType, encryptedWebhook string, msg AlertMessage) error {
	provider, ok := s.providers[channelType]
	if !ok {
		return fmt.Errorf("provedor de alerta não suportado: %s", channelType)
	}
	webhookURL, err := s.secrets.Decrypt(encryptedWebhook)
	if err != nil {
		return err
	}
	return provider.Send(ctx, webhookURL, msg)
}

func (s *Service) SendTestMessage(ctx context.Context, ch sqlc.NotificationChannel) error {
	return s.SendToChannel(ctx, ch.Type, ch.WebhookUrlEncrypted, AlertMessage{
		Kind:        "test",
		ChannelName: ch.Name,
	})
}

// DeliverNextAlert consome uma entrega vencida com FOR UPDATE SKIP LOCKED.
func (s *Service) DeliverNextAlert(ctx context.Context) (bool, error) {
	processed := false
	err := s.store.WithTx(ctx, func(q *sqlc.Queries) error {
		row, err := q.ClaimNextAlertDelivery(ctx)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		processed = true

		var msg AlertMessage
		if err := json.Unmarshal(row.Message, &msg); err != nil {
			return q.MarkAlertDeliveryPermanentFailure(ctx, sqlc.MarkAlertDeliveryPermanentFailureParams{
				ID:       row.DeliveryID,
				Attempts: row.Attempts + 1,
			})
		}

		if err := s.SendToChannel(ctx, row.ChannelType, row.WebhookUrlEncrypted, msg); err != nil {
			attempts := row.Attempts + 1
			retryable := true
			retryAfter := 0.0
			var delErr *DeliveryError
			if errors.As(err, &delErr) {
				retryable = delErr.Retryable
				retryAfter = delErr.RetryAfterSeconds
			}

			s.logger.Warn("Falha na entrega de alerta",
				"id", row.DeliveryID,
				"channelId", row.ChannelID,
				"attempts", attempts,
				"retryable", retryable,
				"error", err,
			)

			if !retryable {
				return q.MarkAlertDeliveryPermanentFailure(ctx, sqlc.MarkAlertDeliveryPermanentFailureParams{
					ID:       row.DeliveryID,
					Attempts: attempts,
				})
			}

			exp := min(int(attempts-1), 7)
			backoff := math.Min(3600, 30*math.Pow(2, float64(exp)))
			delay := math.Max(backoff, retryAfter)
			return q.UpdateAlertDeliveryRetry(ctx, sqlc.UpdateAlertDeliveryRetryParams{
				ID:       row.DeliveryID,
				Attempts: attempts,
				Column3:  delay,
			})
		}

		return q.DeleteAlertDelivery(ctx, row.DeliveryID)
	})
	return processed, err
}

// StartWorker inicia o loop em background que drena entregas pendentes até ctx ser cancelado.
func (s *Service) StartWorker(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		drain := func() {
			for ctx.Err() == nil {
				more, err := s.DeliverNextAlert(ctx)
				if err != nil {
					if ctx.Err() == nil {
						s.logger.Error("Erro ao processar entregas de alerta", "error", err)
					}
					return
				}
				if !more {
					return
				}
			}
		}

		drain()
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				drain()
			}
		}
	}()
	return done
}
