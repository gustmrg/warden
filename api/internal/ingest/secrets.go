package ingest

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"

	"warden/api/internal/alerts"
	"warden/api/internal/secretscan"
	"warden/api/internal/store/sqlc"
)

type SecretStoreResult struct {
	Received int `json:"received"`
	Created  int `json:"created"`
	Updated  int `json:"updated"`
	Ignored  int `json:"ignored"`
}

// StoreSecretReport upserts the findings of a validated report. It never
// closes findings missing from the report: incremental scans only cover new
// commits, and a leaked secret stays in Git history until it is rotated.
func (s *Service) StoreSecretReport(
	ctx context.Context,
	projectID uuid.UUID,
	organizationID uuid.UUID,
	projectName string,
	report secretscan.Report,
) (SecretStoreResult, error) {
	exceptions, err := s.store.Queries.ListSecretExceptionsByProject(ctx, projectID)
	if err != nil {
		return SecretStoreResult{}, err
	}

	result := SecretStoreResult{Received: len(report.Findings)}
	now := time.Now().UTC()
	open := sqlc.SecretStatusOpen

	err = s.store.WithTx(ctx, func(q *sqlc.Queries) error {
		newSecrets := make([]alerts.AlertSecret, 0)
		for _, f := range report.Findings {
			if isSecretException(exceptions, f) {
				result.Ignored++
				continue
			}

			row, err := q.UpsertSecretFinding(ctx, sqlc.UpsertSecretFindingParams{
				OrganizationID: organizationID,
				ProjectID:      projectID,
				Fingerprint:    f.Fingerprint,
				KeyVersion:     report.KeyVersion,
				Scanner:        report.Scanner,
				RuleID:         f.RuleID,
				Description:    optionalString(f.Description),
				FilePath:       f.File,
				Line:           optionalLine(f.Line),
				CommitSha:      f.Commit,
				Branch:         optionalString(report.Branch),
				Verified:       f.Verified,
				SeenAt:         now,
			})
			if err != nil {
				return err
			}
			if !row.Inserted {
				result.Updated++
				continue
			}

			result.Created++
			note := fmt.Sprintf("Detectado pelo %s no commit %s", report.Scanner, f.Commit)
			if report.Branch != "" {
				note += " (branch " + report.Branch + ")"
			}
			if err := q.CreateSecretFindingEvent(ctx, sqlc.CreateSecretFindingEventParams{
				OrganizationID:  organizationID,
				SecretFindingID: row.ID,
				EventType:       "detected",
				ToStatus:        &open,
				Note:            &note,
			}); err != nil {
				return err
			}
			newSecrets = append(newSecrets, alerts.AlertSecret{
				RuleID:   f.RuleID,
				File:     f.File,
				Line:     f.Line,
				Verified: f.Verified,
			})
		}

		return s.alerts.EnqueueSecretAlerts(ctx, q, alerts.SecretAlertInput{
			ProjectID:      projectID,
			OrganizationID: organizationID,
			ProjectName:    projectName,
			Secrets:        newSecrets,
		})
	})
	if err != nil {
		return SecretStoreResult{}, err
	}
	return result, nil
}

func isSecretException(exceptions []sqlc.SecretException, f secretscan.Finding) bool {
	for _, ex := range exceptions {
		switch ex.Kind {
		case "path":
			if secretscan.MatchPath(ex.Value, f.File) {
				return true
			}
		case "rule":
			if ex.Value == f.RuleID {
				return true
			}
		case "fingerprint":
			if ex.Value == f.Fingerprint {
				return true
			}
		}
	}
	return false
}

func optionalString(v string) *string {
	if v == "" {
		return nil
	}
	return &v
}

func optionalLine(v int32) *int32 {
	if v <= 0 {
		return nil
	}
	return &v
}
