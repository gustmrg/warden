package secscan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"warden/api/internal/crypto"
	"warden/api/internal/store/sqlc"
)

const (
	ZAPToolName           = "OWASP ZAP"
	defaultZAPTimeoutSecs = 900
	maxScanLogTailBytes   = 64 * 1024
)

var (
	ErrTargetUnverified     = errors.New("target domain ownership must be verified before running OWASP ZAP scans")
	ErrProductionDisallowed = errors.New("OWASP ZAP API scans are restricted to non-production (staging) targets")
	ErrMissingOpenAPIURL    = errors.New("OWASP ZAP API scans require an OpenAPI spec URL configured on the target")
	ErrScanConflict         = errors.New("a security scan of this profile is already queued or running for this target")
	ErrScanNotFound         = errors.New("security scan run not found")
	ErrScanNotCancellable   = errors.New("security scan run is no longer active")
	ErrScanNotActive        = errors.New("security scan run is not currently running")
)

// TargetAuthHeader holds decrypted optional test-account authentication for worker scans.
type TargetAuthHeader struct {
	HeaderName  string `json:"headerName,omitempty"`
	HeaderValue string `json:"headerValue,omitempty"`
}

// ClaimedScanJob is returned to `warden worker` when claiming a queued OWASP ZAP scan.
type ClaimedScanJob struct {
	RunID          uuid.UUID               `json:"runId"`
	OrganizationID uuid.UUID               `json:"organizationId"`
	ProjectID      uuid.UUID               `json:"projectId"`
	TargetID       uuid.UUID               `json:"targetId"`
	TargetName     string                  `json:"targetName"`
	Source         sqlc.SecurityScanSource `json:"source"`
	TargetURL      string                  `json:"targetUrl"`
	OpenAPIURL     *string                 `json:"openapiUrl,omitempty"`
	AuthHeader     *TargetAuthHeader       `json:"authHeader,omitempty"`
	TimeoutSeconds int                     `json:"timeoutSeconds"`
}

// ValidateZAPScanPolicy enforces mandatory ownership and environment guardrails before queueing a ZAP scan.
func ValidateZAPScanPolicy(target sqlc.ProjectTarget, profile sqlc.TargetScanProfile) (sqlc.SecurityScanSource, error) {
	if target.VerifiedAt == nil {
		return "", ErrTargetUnverified
	}
	switch profile {
	case sqlc.TargetScanProfileZapBaseline:
		return sqlc.SecurityScanSourceZapBaseline, nil
	case sqlc.TargetScanProfileZapApi:
		if target.Environment == sqlc.TargetEnvironmentProduction {
			return "", ErrProductionDisallowed
		}
		if target.OpenapiUrl == nil || strings.TrimSpace(*target.OpenapiUrl) == "" {
			return "", ErrMissingOpenAPIURL
		}
		return sqlc.SecurityScanSourceZapApi, nil
	default:
		return "", fmt.Errorf("unsupported worker scan profile %q", profile)
	}
}

// QueueZAPScan validates guardrails and enqueues an OWASP ZAP scan run for `warden worker`.
func (s *Service) QueueZAPScan(
	ctx context.Context,
	target sqlc.ProjectTarget,
	profile sqlc.TargetScanProfile,
	triggeredBy *uuid.UUID,
) (sqlc.SecurityScanRun, error) {
	source, err := ValidateZAPScanPolicy(target, profile)
	if err != nil {
		return sqlc.SecurityScanRun{}, err
	}

	tid := target.ID
	summary := fmt.Sprintf("Queued %s scan for %s", source, target.Url)
	run, err := s.store.Queries.CreateSecurityScanRun(ctx, sqlc.CreateSecurityScanRunParams{
		OrganizationID:    target.OrganizationID,
		ProjectID:         target.ProjectID,
		TargetID:          &tid,
		TriggeredByUserID: triggeredBy,
		Source:            source,
		ToolName:          ZAPToolName,
		ToolVersion:       "",
		Status:            sqlc.SecurityScanStatusQueued,
		Summary:           &summary,
	})
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return sqlc.SecurityScanRun{}, ErrScanConflict
		}
		return sqlc.SecurityScanRun{}, fmt.Errorf("queue security scan: %w", err)
	}
	return run, nil
}

// ClaimNextScan atomically claims the oldest queued ZAP scan run and returns its execution payload.
func (s *Service) ClaimNextScan(ctx context.Context, secrets *crypto.SecretBox) (*ClaimedScanJob, error) {
	run, err := s.store.Queries.ClaimNextQueuedSecurityScanRun(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("claim queued security scan: %w", err)
	}

	if run.TargetID == nil {
		errMsg := "Scan run has no target configured"
		now := time.Now().UTC()
		_, _ = s.store.Queries.UpdateSecurityScanRunProgress(ctx, sqlc.UpdateSecurityScanRunProgressParams{
			ID:           run.ID,
			Status:       sqlc.SecurityScanStatusFailed,
			ErrorMessage: &errMsg,
			FinishedAt:   &now,
		})
		return nil, nil
	}

	target, err := s.store.Queries.GetProjectTargetByID(ctx, *run.TargetID)
	if err != nil {
		errMsg := "Target was deleted before scan started"
		now := time.Now().UTC()
		_, _ = s.store.Queries.UpdateSecurityScanRunProgress(ctx, sqlc.UpdateSecurityScanRunProgressParams{
			ID:           run.ID,
			Status:       sqlc.SecurityScanStatusFailed,
			ErrorMessage: &errMsg,
			FinishedAt:   &now,
		})
		return nil, nil
	}

	var authHeader *TargetAuthHeader
	if target.AuthConfigEncrypted != nil && strings.TrimSpace(*target.AuthConfigEncrypted) != "" && secrets != nil && secrets.Configured() {
		if plain, derr := secrets.Decrypt(*target.AuthConfigEncrypted); derr == nil {
			var parsed TargetAuthHeader
			if json.Unmarshal([]byte(plain), &parsed) == nil && strings.TrimSpace(parsed.HeaderName) != "" && strings.TrimSpace(parsed.HeaderValue) != "" {
				authHeader = &parsed
			}
		}
	}

	return &ClaimedScanJob{
		RunID:          run.ID,
		OrganizationID: run.OrganizationID,
		ProjectID:      run.ProjectID,
		TargetID:       target.ID,
		TargetName:     target.Name,
		Source:         run.Source,
		TargetURL:      target.Url,
		OpenAPIURL:     target.OpenapiUrl,
		AuthHeader:     authHeader,
		TimeoutSeconds: defaultZAPTimeoutSecs,
	}, nil
}

// UpdateScanProgress updates status, summary, error, and log tail for a worker-managed scan run.
func (s *Service) UpdateScanProgress(
	ctx context.Context,
	runID uuid.UUID,
	status sqlc.SecurityScanStatus,
	summary *string,
	errorMessage *string,
	logTail *string,
) (sqlc.SecurityScanRun, error) {
	if logTail != nil && len(*logTail) > maxScanLogTailBytes {
		trimmed := (*logTail)[len(*logTail)-maxScanLogTailBytes:]
		logTail = &trimmed
	}
	var finishedAt *time.Time
	if status == sqlc.SecurityScanStatusSucceeded || status == sqlc.SecurityScanStatusFailed || status == sqlc.SecurityScanStatusCancelled {
		now := time.Now().UTC()
		finishedAt = &now
	}
	updated, err := s.store.Queries.UpdateSecurityScanRunProgress(ctx, sqlc.UpdateSecurityScanRunProgressParams{
		ID:           runID,
		Status:       status,
		Summary:      summary,
		ErrorMessage: errorMessage,
		LogTail:      logTail,
		FinishedAt:   finishedAt,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return sqlc.SecurityScanRun{}, ErrScanNotFound
	}
	return updated, err
}

// CancelScan marks a queued or running security scan as cancelled.
func (s *Service) CancelScan(ctx context.Context, runID uuid.UUID) (sqlc.SecurityScanRun, error) {
	updated, err := s.store.Queries.CancelSecurityScanRun(ctx, runID)
	if errors.Is(err, pgx.ErrNoRows) {
		if _, gerr := s.store.Queries.GetSecurityScanRunByID(ctx, runID); errors.Is(gerr, pgx.ErrNoRows) {
			return sqlc.SecurityScanRun{}, ErrScanNotFound
		}
		return sqlc.SecurityScanRun{}, ErrScanNotCancellable
	}
	return updated, err
}

// CompleteScanWithSARIF ingests the SARIF report produced by a worker scan into the existing scan run.
func (s *Service) CompleteScanWithSARIF(ctx context.Context, runID uuid.UUID, sarifPayload []byte, logTail *string) (IngestResult, error) {
	row, err := s.store.Queries.GetSecurityScanRunByID(ctx, runID)
	if errors.Is(err, pgx.ErrNoRows) {
		return IngestResult{}, ErrScanNotFound
	}
	if err != nil {
		return IngestResult{}, err
	}
	if row.Status != sqlc.SecurityScanStatusRunning {
		return IngestResult{}, ErrScanNotActive
	}

	if logTail != nil {
		if len(*logTail) > maxScanLogTailBytes {
			trimmed := (*logTail)[len(*logTail)-maxScanLogTailBytes:]
			logTail = &trimmed
		}
		_, _ = s.store.Queries.UpdateSecurityScanRunProgress(ctx, sqlc.UpdateSecurityScanRunProgressParams{
			ID:      runID,
			Status:  sqlc.SecurityScanStatusRunning,
			LogTail: logTail,
		})
	}

	results, err := s.IngestSARIF(ctx, IngestSARIFInput{
		OrganizationID:    row.OrganizationID,
		ProjectID:         row.ProjectID,
		TargetID:          row.TargetID,
		TriggeredByUserID: row.TriggeredByUserID,
		ExistingRunID:     &runID,
		Source:            row.Source,
		CategoryOverride:  sqlc.SecurityFindingCategoryDast,
		Payload:           sarifPayload,
	})
	if err != nil {
		return IngestResult{}, err
	}
	if row.TargetID != nil {
		now := time.Now().UTC()
		_ = s.store.Queries.TouchProjectTargetScanned(ctx, sqlc.TouchProjectTargetScannedParams{
			ID:            *row.TargetID,
			LastScannedAt: &now,
		})
	}
	if len(results) == 0 {
		return IngestResult{RunID: runID, ProjectID: row.ProjectID, Source: row.Source}, nil
	}
	return results[0], nil
}
