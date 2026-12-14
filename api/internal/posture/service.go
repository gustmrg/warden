package posture

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"

	"warden/api/internal/crypto"
	"warden/api/internal/secscan"
	"warden/api/internal/store"
	"warden/api/internal/store/sqlc"
)

// Service orchestrates target domain verification and passive HTTP/TLS posture scans.
type Service struct {
	store        *store.Store
	secscan      *secscan.Service
	secrets      *crypto.SecretBox
	allowPrivate bool
	auditor      *Auditor
	verifier     *Verifier
	logger       *slog.Logger
}

func NewService(st *store.Store, sec *secscan.Service, secrets *crypto.SecretBox, allowPrivate bool, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		store:        st,
		secscan:      sec,
		secrets:      secrets,
		allowPrivate: allowPrivate,
		auditor:      &Auditor{AllowPrivate: allowPrivate},
		verifier:     &Verifier{AllowPrivate: allowPrivate},
		logger:       logger,
	}
}

// VerifyTarget checks domain ownership and updates project_target.verified_at when valid.
func (s *Service) VerifyTarget(ctx context.Context, target sqlc.ProjectTarget, method sqlc.TargetVerificationMethod) (sqlc.ProjectTarget, error) {
	if err := s.verifier.Verify(ctx, target.Url, target.VerificationToken, method); err != nil {
		return sqlc.ProjectTarget{}, err
	}
	now := time.Now().UTC()
	m := method
	return s.store.Queries.MarkProjectTargetVerified(ctx, sqlc.MarkProjectTargetVerifiedParams{
		ID:                 target.ID,
		VerificationMethod: &m,
		VerifiedAt:         &now,
	})
}

// ScanTarget runs a passive HTTP/TLS posture scan against target and reconciles findings.
func (s *Service) ScanTarget(ctx context.Context, target sqlc.ProjectTarget, triggeredBy *uuid.UUID) (secscan.IngestResult, error) {
	startedAt := time.Now().UTC()

	var authCfg *AuthConfig
	if target.AuthConfigEncrypted != nil && strings.TrimSpace(*target.AuthConfigEncrypted) != "" && s.secrets != nil && s.secrets.Configured() {
		plain, err := s.secrets.Decrypt(*target.AuthConfigEncrypted)
		if err == nil {
			var parsed AuthConfig
			if json.Unmarshal([]byte(plain), &parsed) == nil {
				authCfg = &parsed
			}
		}
	}

	findings, auditErr := s.auditor.Audit(ctx, target.Url, authCfg)
	if auditErr != nil {
		finishedAt := time.Now().UTC()
		errMsg := auditErr.Error()
		summary := fmt.Sprintf("HTTP/TLS audit failed for %s", target.Url)
		tid := target.ID
		_, _ = s.store.Queries.CreateSecurityScanRun(ctx, sqlc.CreateSecurityScanRunParams{
			OrganizationID:    target.OrganizationID,
			ProjectID:         target.ProjectID,
			TargetID:          &tid,
			TriggeredByUserID: triggeredBy,
			Source:            sqlc.SecurityScanSourceHttpTls,
			ToolName:          ToolName,
			ToolVersion:       ToolVersion,
			Status:            sqlc.SecurityScanStatusFailed,
			Summary:           &summary,
			ErrorMessage:      &errMsg,
			StartedAt:         &startedAt,
			FinishedAt:        &finishedAt,
		})
		return secscan.IngestResult{}, auditErr
	}

	tid := target.ID
	summary := fmt.Sprintf("Passive HTTP/TLS audit completed for %s with %d finding(s)", target.Url, len(findings))
	res, err := s.secscan.IngestFindings(ctx, secscan.IngestInput{
		OrganizationID:    target.OrganizationID,
		ProjectID:         target.ProjectID,
		TargetID:          &tid,
		TriggeredByUserID: triggeredBy,
		Source:            sqlc.SecurityScanSourceHttpTls,
		ToolName:          ToolName,
		ToolVersion:       ToolVersion,
		Summary:           &summary,
		Findings:          findings,
		ResolveMissing:    true,
	})
	if err != nil {
		return secscan.IngestResult{}, err
	}

	now := time.Now().UTC()
	_ = s.store.Queries.TouchProjectTargetScanned(ctx, sqlc.TouchProjectTargetScannedParams{
		ID:            target.ID,
		LastScannedAt: &now,
	})
	return res, nil
}

// ScanScheduledTargets runs passive HTTP/TLS scans for all enabled targets that opted into scheduled scanning.
func (s *Service) ScanScheduledTargets(ctx context.Context) (int, error) {
	targets, err := s.store.Queries.ListScheduledProjectTargets(ctx)
	if err != nil {
		return 0, err
	}
	scanned := 0
	for _, target := range targets {
		if ctx.Err() != nil {
			return scanned, ctx.Err()
		}
		if _, err := s.ScanTarget(ctx, target, nil); err != nil {
			s.logger.Warn("scheduled HTTP/TLS posture scan failed", "targetId", target.ID, "url", target.Url, "error", err)
			continue
		}
		scanned++
	}
	return scanned, nil
}
