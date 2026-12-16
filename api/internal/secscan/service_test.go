package secscan

import (
	"testing"
	"time"

	"warden/api/internal/store/sqlc"
)

func TestNextStatusOnObservation(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	past := now.Add(-time.Hour)
	future := now.Add(24 * time.Hour)
	resolvedAt := now.Add(-48 * time.Hour)

	cases := []struct {
		name           string
		existing       sqlc.SecurityFinding
		wantStatus     sqlc.FindingStatus
		wantEventType  string
		wantResolved   bool
		wantExpiration bool
	}{
		{
			name:          "open stays open",
			existing:      sqlc.SecurityFinding{Status: sqlc.FindingStatusOpen},
			wantStatus:    sqlc.FindingStatusOpen,
			wantEventType: "",
		},
		{
			name:          "resolved reopens",
			existing:      sqlc.SecurityFinding{Status: sqlc.FindingStatusResolved, ResolvedAt: &resolvedAt},
			wantStatus:    sqlc.FindingStatusOpen,
			wantEventType: "reopened",
			wantResolved:  false,
		},
		{
			name:           "accepted unexpired stays accepted",
			existing:       sqlc.SecurityFinding{Status: sqlc.FindingStatusAccepted, AcceptedExpiresAt: &future},
			wantStatus:     sqlc.FindingStatusAccepted,
			wantEventType:  "",
			wantExpiration: true,
		},
		{
			name:           "accepted expired reopens",
			existing:       sqlc.SecurityFinding{Status: sqlc.FindingStatusAccepted, AcceptedExpiresAt: &past},
			wantStatus:     sqlc.FindingStatusOpen,
			wantEventType:  "acceptance_expired",
			wantExpiration: false,
		},
		{
			name:          "not_applicable stays not_applicable",
			existing:      sqlc.SecurityFinding{Status: sqlc.FindingStatusNotApplicable},
			wantStatus:    sqlc.FindingStatusNotApplicable,
			wantEventType: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, resAt, expAt, evType, _ := NextStatusOnObservation(tc.existing, now)
			if st != tc.wantStatus {
				t.Errorf("status = %q, want %q", st, tc.wantStatus)
			}
			if evType != tc.wantEventType {
				t.Errorf("eventType = %q, want %q", evType, tc.wantEventType)
			}
			if (resAt != nil) != tc.wantResolved {
				t.Errorf("resolvedAt != nil is %v, want %v", resAt != nil, tc.wantResolved)
			}
			if (expAt != nil) != tc.wantExpiration {
				t.Errorf("acceptedExpiresAt != nil is %v, want %v", expAt != nil, tc.wantExpiration)
			}
		})
	}
}
