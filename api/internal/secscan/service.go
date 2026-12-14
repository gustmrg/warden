package secscan

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"warden/api/internal/sarif"
	"warden/api/internal/store"
	"warden/api/internal/store/sqlc"
)

// Service persists security scan runs and reconciles findings (deduplication, reopening, auto-resolution).
type Service struct {
	store *store.Store
}

func NewService(st *store.Store) *Service {
	return &Service{store: st}
}

// IngestInput describes a completed scan's normalized findings to reconcile for a project.
type IngestInput struct {
	OrganizationID    uuid.UUID
	ProjectID         uuid.UUID
	TargetID          *uuid.UUID
	TriggeredByUserID *uuid.UUID
	ExistingRunID     *uuid.UUID
	Source            sqlc.SecurityScanSource
	ToolName          string
	ToolVersion       string
	CommitSHA         *string
	Summary           *string
	Findings          []sarif.Finding
	ResolveMissing    bool
	Now               time.Time
}

// IngestResult summarizes the reconciled scan run.
type IngestResult struct {
	RunID            uuid.UUID               `json:"runId"`
	ProjectID        uuid.UUID               `json:"projectId"`
	Source           sqlc.SecurityScanSource `json:"source"`
	ToolName         string                  `json:"toolName"`
	ToolVersion      string                  `json:"toolVersion"`
	FindingsTotal    int                     `json:"findingsTotal"`
	FindingsNew      int                     `json:"findingsNew"`
	FindingsResolved int                     `json:"findingsResolved"`
}

// IngestSARIFInput describes a SARIF payload uploaded for a project.
type IngestSARIFInput struct {
	OrganizationID    uuid.UUID
	ProjectID         uuid.UUID
	TargetID          *uuid.UUID
	TriggeredByUserID *uuid.UUID
	ExistingRunID     *uuid.UUID
	Source            sqlc.SecurityScanSource
	CommitSHA         *string
	CategoryOverride  sqlc.SecurityFindingCategory
	Payload           []byte
}

// IngestSARIF parses a SARIF 2.1.0 payload and reconciles every run it contains.
func (s *Service) IngestSARIF(ctx context.Context, in IngestSARIFInput) ([]IngestResult, error) {
	runs, err := sarif.Parse(in.Payload, in.CategoryOverride)
	if err != nil {
		return nil, err
	}

	source := in.Source
	if source == "" {
		source = sqlc.SecurityScanSourceSarif
	}

	results := make([]IngestResult, 0, len(runs))
	for i, run := range runs {
		var existingRunID *uuid.UUID
		if i == 0 && in.ExistingRunID != nil {
			existingRunID = in.ExistingRunID
		}
		summary := fmt.Sprintf("%s reported %d finding(s)", run.ToolName, len(run.Findings))
		res, err := s.IngestFindings(ctx, IngestInput{
			OrganizationID:    in.OrganizationID,
			ProjectID:         in.ProjectID,
			TargetID:          in.TargetID,
			TriggeredByUserID: in.TriggeredByUserID,
			ExistingRunID:     existingRunID,
			Source:            source,
			ToolName:          run.ToolName,
			ToolVersion:       run.ToolVersion,
			CommitSHA:         in.CommitSHA,
			Summary:           &summary,
			Findings:          run.Findings,
			ResolveMissing:    true,
		})
		if err != nil {
			return nil, err
		}
		results = append(results, res)
	}

	return results, nil
}

// IngestFindings records a scan run and reconciles findings against the project's existing state.
func (s *Service) IngestFindings(ctx context.Context, in IngestInput) (IngestResult, error) {
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	toolName := strings.TrimSpace(in.ToolName)
	if toolName == "" {
		toolName = string(in.Source)
	}
	toolVersion := strings.TrimSpace(in.ToolVersion)

	var result IngestResult
	err := s.store.WithTx(ctx, func(q *sqlc.Queries) error {
		var runID uuid.UUID
		if in.ExistingRunID != nil {
			runID = *in.ExistingRunID
		} else {
			created, err := q.CreateSecurityScanRun(ctx, sqlc.CreateSecurityScanRunParams{
				OrganizationID:    in.OrganizationID,
				ProjectID:         in.ProjectID,
				TargetID:          in.TargetID,
				TriggeredByUserID: in.TriggeredByUserID,
				Source:            in.Source,
				ToolName:          toolName,
				ToolVersion:       toolVersion,
				Status:            sqlc.SecurityScanStatusSucceeded,
				CommitSha:         in.CommitSHA,
				Summary:           in.Summary,
				StartedAt:         &now,
				FinishedAt:        &now,
			})
			if err != nil {
				return fmt.Errorf("create security scan run: %w", err)
			}
			runID = created.ID
		}

		existingRows, err := q.ListSecurityFindingsByProjectAndTool(ctx, sqlc.ListSecurityFindingsByProjectAndToolParams{
			ProjectID: in.ProjectID,
			Source:    in.Source,
			ToolName:  toolName,
			TargetID:  in.TargetID,
		})
		if err != nil {
			return fmt.Errorf("list existing security findings: %w", err)
		}

		existingByFP := make(map[string]sqlc.SecurityFinding, len(existingRows))
		for _, row := range existingRows {
			existingByFP[row.Fingerprint] = row
		}

		seen := make(map[string]struct{}, len(in.Findings))
		var newCount, resolvedCount int

		for _, f := range in.Findings {
			if f.Fingerprint == "" {
				continue
			}
			seen[f.Fingerprint] = struct{}{}

			existing, found := existingByFP[f.Fingerprint]
			if !found {
				// Also check project-wide fingerprint in case the same rule/location was previously
				// reported under a slightly different tool version or source.
				if byFP, err := q.GetSecurityFindingByProjectFingerprint(ctx, sqlc.GetSecurityFindingByProjectFingerprintParams{
					ProjectID:   in.ProjectID,
					Fingerprint: f.Fingerprint,
				}); err == nil {
					existing = byFP
					found = true
				}
			}

			if !found {
				created, err := q.CreateSecurityFinding(ctx, sqlc.CreateSecurityFindingParams{
					OrganizationID:   in.OrganizationID,
					ProjectID:        in.ProjectID,
					TargetID:         in.TargetID,
					LastScanRunID:    &runID,
					Source:           in.Source,
					ToolName:         toolName,
					Category:         f.Category,
					Fingerprint:      f.Fingerprint,
					RuleID:           f.RuleID,
					Title:            f.Title,
					Description:      f.Description,
					Severity:         f.Severity,
					CweID:            f.CWEID,
					OwaspCategory:    f.OWASPCategory,
					Location:         f.Location,
					Method:           f.Method,
					EvidenceRedacted: f.EvidenceRedacted,
					Remediation:      f.Remediation,
					FirstSeenAt:      now,
				})
				if err != nil {
					return fmt.Errorf("create security finding: %w", err)
				}
				toSt := sqlc.FindingStatusOpen
				note := fmt.Sprintf("Detected by %s (%s)", toolName, f.RuleID)
				if err := q.CreateSecurityFindingEvent(ctx, sqlc.CreateSecurityFindingEventParams{
					OrganizationID: in.OrganizationID,
					FindingID:      created.ID,
					ActorUserID:    in.TriggeredByUserID,
					EventType:      "detected",
					ToStatus:       &toSt,
					Note:           &note,
				}); err != nil {
					return fmt.Errorf("create security finding detected event: %w", err)
				}
				newCount++
				continue
			}

			nextStatus, nextResolvedAt, nextAcceptedExp, eventType, eventNote := NextStatusOnObservation(existing, now)
			if _, err := q.UpdateSecurityFindingObservation(ctx, sqlc.UpdateSecurityFindingObservationParams{
				ID:                existing.ID,
				LastScanRunID:     &runID,
				TargetID:          in.TargetID,
				Category:          f.Category,
				RuleID:            f.RuleID,
				Title:             f.Title,
				Description:       f.Description,
				Severity:          f.Severity,
				CweID:             f.CWEID,
				OwaspCategory:     f.OWASPCategory,
				Location:          f.Location,
				Method:            f.Method,
				EvidenceRedacted:  f.EvidenceRedacted,
				Remediation:       f.Remediation,
				Status:            nextStatus,
				LastSeenAt:        now,
				ResolvedAt:        nextResolvedAt,
				AcceptedExpiresAt: nextAcceptedExp,
			}); err != nil {
				return fmt.Errorf("update security finding: %w", err)
			}

			if eventType != "" {
				fromSt := existing.Status
				toSt := nextStatus
				if err := q.CreateSecurityFindingEvent(ctx, sqlc.CreateSecurityFindingEventParams{
					OrganizationID: in.OrganizationID,
					FindingID:      existing.ID,
					ActorUserID:    in.TriggeredByUserID,
					EventType:      eventType,
					FromStatus:     &fromSt,
					ToStatus:       &toSt,
					Note:           &eventNote,
				}); err != nil {
					return fmt.Errorf("create security finding transition event: %w", err)
				}
				if nextStatus == sqlc.FindingStatusOpen && existing.Status != sqlc.FindingStatusOpen {
					newCount++
				}
			}
		}

		if in.ResolveMissing {
			for _, row := range existingRows {
				if row.Status != sqlc.FindingStatusOpen {
					continue
				}
				if _, stillPresent := seen[row.Fingerprint]; stillPresent {
					continue
				}
				if err := q.ResolveSecurityFinding(ctx, sqlc.ResolveSecurityFindingParams{
					ID:         row.ID,
					ResolvedAt: &now,
				}); err != nil {
					return fmt.Errorf("resolve security finding: %w", err)
				}
				fromSt := row.Status
				toSt := sqlc.FindingStatusResolved
				note := fmt.Sprintf("No longer reported by %s", toolName)
				if err := q.CreateSecurityFindingEvent(ctx, sqlc.CreateSecurityFindingEventParams{
					OrganizationID: in.OrganizationID,
					FindingID:      row.ID,
					ActorUserID:    in.TriggeredByUserID,
					EventType:      "resolved",
					FromStatus:     &fromSt,
					ToStatus:       &toSt,
					Note:           &note,
				}); err != nil {
					return fmt.Errorf("create security finding resolved event: %w", err)
				}
				resolvedCount++
			}
		}

		summary := in.Summary
		if summary == nil {
			s := fmt.Sprintf("%s finished with %d finding(s) (%d new, %d resolved)", toolName, len(seen), newCount, resolvedCount)
			summary = &s
		}

		if _, err := q.UpdateSecurityScanRunSummary(ctx, sqlc.UpdateSecurityScanRunSummaryParams{
			ID:               runID,
			Status:           sqlc.SecurityScanStatusSucceeded,
			Summary:          summary,
			FindingsTotal:    int32(len(seen)),
			FindingsNew:      int32(newCount),
			FindingsResolved: int32(resolvedCount),
			FinishedAt:       &now,
		}); err != nil {
			return fmt.Errorf("update security scan run summary: %w", err)
		}

		result = IngestResult{
			RunID:            runID,
			ProjectID:        in.ProjectID,
			Source:           in.Source,
			ToolName:         toolName,
			ToolVersion:      toolVersion,
			FindingsTotal:    len(seen),
			FindingsNew:      newCount,
			FindingsResolved: resolvedCount,
		}
		return nil
	})
	if err != nil {
		return IngestResult{}, err
	}
	return result, nil
}

// NextStatusOnObservation determines the reconciled status when an existing finding is observed again.
func NextStatusOnObservation(
	existing sqlc.SecurityFinding,
	now time.Time,
) (status sqlc.FindingStatus, resolvedAt *time.Time, acceptedExpiresAt *time.Time, eventType string, eventNote string) {
	switch existing.Status {
	case sqlc.FindingStatusResolved, sqlc.FindingStatusWithdrawn:
		return sqlc.FindingStatusOpen, nil, existing.AcceptedExpiresAt, "reopened", "Finding detected again in a new scan."
	case sqlc.FindingStatusAccepted:
		if existing.AcceptedExpiresAt != nil && !existing.AcceptedExpiresAt.After(now) {
			return sqlc.FindingStatusOpen, nil, nil, "acceptance_expired", "Accepted risk expired and finding is still present."
		}
		return sqlc.FindingStatusAccepted, existing.ResolvedAt, existing.AcceptedExpiresAt, "", ""
	default:
		return existing.Status, existing.ResolvedAt, existing.AcceptedExpiresAt, "", ""
	}
}
