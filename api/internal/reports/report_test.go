package reports

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"warden/api/internal/store/sqlc"
)

var (
	now     = time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	acmeID  = uuid.MustParse("00000000-0000-0000-0000-00000000000a")
	betaID  = uuid.MustParse("00000000-0000-0000-0000-00000000000b")
	payAPI  = uuid.MustParse("00000000-0000-0000-0000-0000000000a1")
	payWeb  = uuid.MustParse("00000000-0000-0000-0000-0000000000a2")
	betaApp = uuid.MustParse("00000000-0000-0000-0000-0000000000b1")
)

func ptr[T any](v T) *T { return &v }

func project(id, group uuid.UUID, groupName string) sqlc.ListProjectsWithGroupRow {
	return sqlc.ListProjectsWithGroupRow{ID: id, GroupID: group, GroupName: groupName, Name: id.String()[34:]}
}

func finding(project, group uuid.UUID, status sqlc.FindingStatus, sev sqlc.Severity) sqlc.ListReportFindingsRow {
	return sqlc.ListReportFindingsRow{
		ID: uuid.New(), ProjectID: project, GroupID: group, Status: status, Severity: sev,
		FirstSeenAt: now.AddDate(0, 0, -20), PkgName: "lodash", PkgVersion: "4.17.20", CanonicalID: "CVE-2026-0001",
	}
}

func TestBuildAggregatesPerClientAndTotals(t *testing.T) {
	projects := []sqlc.ListProjectsWithGroupRow{
		project(payAPI, acmeID, "Acme"),
		project(payWeb, acmeID, "Acme"),
		project(betaApp, betaID, "Beta"),
	}

	overdueKEV := finding(payAPI, acmeID, sqlc.FindingStatusOpen, sqlc.SeverityCritical)
	overdueKEV.InKev = true
	overdueKEV.DueAt = ptr(now.Add(-time.Hour))

	onTrack := finding(payWeb, acmeID, sqlc.FindingStatusOpen, sqlc.SeverityHigh)
	onTrack.DueAt = ptr(now.AddDate(0, 0, 10))

	devOnly := finding(payWeb, acmeID, sqlc.FindingStatusOpen, sqlc.SeverityCritical)
	devOnly.IsDev = true
	devOnly.DueAt = ptr(now.Add(-time.Hour))

	resolved4d := finding(payAPI, acmeID, sqlc.FindingStatusResolved, sqlc.SeverityHigh)
	resolved4d.FirstSeenAt = now.AddDate(0, 0, -10)
	resolved4d.ResolvedAt = ptr(now.AddDate(0, 0, -6))

	resolved9d := finding(betaApp, betaID, sqlc.FindingStatusResolved, sqlc.SeverityMedium)
	resolved9d.FirstSeenAt = now.AddDate(0, 0, -12)
	resolved9d.ResolvedAt = ptr(now.AddDate(0, 0, -3))

	expiringSoon := finding(betaApp, betaID, sqlc.FindingStatusAccepted, sqlc.SeverityHigh)
	expiringSoon.AcceptedExpiresAt = ptr(now.AddDate(0, 0, 3))
	expiringSoon.Justification = ptr("Mitigated by WAF")
	expiringSoon.DecidedBy = ptr("Ana")

	expiringLater := finding(payAPI, acmeID, sqlc.FindingStatusAccepted, sqlc.SeverityMedium)
	expiringLater.AcceptedExpiresAt = ptr(now.AddDate(0, 0, 60))

	expired := finding(payWeb, acmeID, sqlc.FindingStatusAccepted, sqlc.SeverityHigh)
	expired.AcceptedExpiresAt = ptr(now.Add(-time.Hour))

	outOfScope := finding(uuid.New(), uuid.New(), sqlc.FindingStatusOpen, sqlc.SeverityCritical)

	r := Build("All clients", projects, []sqlc.ListReportFindingsRow{
		overdueKEV, onTrack, devOnly, resolved4d, resolved9d, expiringLater, expiringSoon, expired, outOfScope,
	}, now)

	if len(r.Clients) != 2 || r.Clients[0].Name != "Acme" || r.Clients[1].Name != "Beta" {
		t.Fatalf("unexpected clients: %+v", r.Clients)
	}

	acme := r.Clients[0].Metrics
	if acme.Projects != 2 || acme.OpenProduction != 2 || acme.KEV != 1 || acme.Critical != 1 || acme.High != 1 {
		t.Fatalf("unexpected Acme counts (dev findings must be excluded): %+v", acme)
	}
	if acme.SLATracked != 2 || acme.SLAOverdue != 1 || acme.WithinSLAPct != 50 {
		t.Fatalf("unexpected Acme SLA posture: %+v", acme)
	}
	if acme.MTTRDays == nil || *acme.MTTRDays != 4 {
		t.Fatalf("expected Acme MTTR of 4 days, got %v", acme.MTTRDays)
	}
	// An expired acceptance is not "expiring soon": they are reported apart.
	if acme.AcceptedRisks != 2 || acme.AcceptedExpired != 1 || acme.AcceptedExpiringSoon != 0 {
		t.Fatalf("unexpected Acme accepted risks: %+v", acme)
	}

	beta := r.Clients[1].Metrics
	if beta.OpenProduction != 0 || beta.WithinSLAPct != 100 || beta.AcceptedRisks != 1 || beta.AcceptedExpiringSoon != 1 {
		t.Fatalf("unexpected Beta metrics: %+v", beta)
	}

	tot := r.Totals
	if tot.Projects != 3 || tot.OpenProduction != 2 || tot.AcceptedRisks != 3 || tot.AcceptedExpiringSoon != 1 || tot.AcceptedExpired != 1 {
		t.Fatalf("unexpected totals: %+v", tot)
	}
	// MTTR is the mean over all resolved findings, not the mean of per-client means.
	if tot.MTTRDays == nil || *tot.MTTRDays != 6.5 || tot.ResolvedInWindow != 2 {
		t.Fatalf("expected total MTTR of 6.5 days over 2 findings, got %v / %d", tot.MTTRDays, tot.ResolvedInWindow)
	}

	if len(r.AcceptedRisks) != 3 || r.AcceptedRisks[0].FindingID != expired.ID || r.AcceptedRisks[1].FindingID != expiringSoon.ID {
		t.Fatalf("accepted risks must be sorted by soonest expiration: %+v", r.AcceptedRisks)
	}
	if got := r.AcceptedRisks[1]; got.Justification != "Mitigated by WAF" || got.DecidedBy != "Ana" || got.ClientID != betaID {
		t.Fatalf("unexpected accepted risk: %+v", got)
	}
}

func TestBuildWithoutFindings(t *testing.T) {
	r := Build("Acme", []sqlc.ListProjectsWithGroupRow{project(payAPI, acmeID, "Acme")}, nil, now)
	if r.Totals.WithinSLAPct != 100 || r.Totals.MTTRDays != nil || len(r.AcceptedRisks) != 0 || r.Clients[0].Projects != 1 {
		t.Fatalf("unexpected empty report: %+v", r)
	}
}

func TestWriteCSVNeutralizesFormulas(t *testing.T) {
	risk := finding(payAPI, acmeID, sqlc.FindingStatusAccepted, sqlc.SeverityHigh)
	risk.GroupName = "=HYPERLINK(\"https://evil\")"
	risk.Justification = ptr("+cmd|' /C calc'!A0")
	risk.AcceptedExpiresAt = ptr(now.AddDate(0, 0, 30))
	r := Build("All clients", []sqlc.ListProjectsWithGroupRow{project(payAPI, acmeID, risk.GroupName)}, []sqlc.ListReportFindingsRow{risk}, now)

	var buf bytes.Buffer
	if err := WriteCSV(&buf, r); err != nil {
		t.Fatal(err)
	}
	cr := csv.NewReader(&buf)
	cr.FieldsPerRecord = -1
	records, err := cr.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range records {
		for _, field := range rec {
			if field != "" && strings.ContainsRune("=+@", rune(field[0])) {
				t.Fatalf("unescaped formula-like field %q in %v", field, rec)
			}
		}
	}
	last := records[len(records)-1]
	if last[4] != "CVE-2026-0001" || last[9] != "2026-12-26" {
		t.Fatalf("unexpected accepted risk row: %v", last)
	}
}

func TestWritePDF(t *testing.T) {
	risk := finding(payAPI, acmeID, sqlc.FindingStatusAccepted, sqlc.SeverityCritical)
	risk.Justification = ptr(strings.Repeat("Compensating control documented in the risk register. ", 8))
	rows := []sqlc.ListReportFindingsRow{}
	for range 60 {
		rows = append(rows, risk)
	}
	r := Build("Pagamentos & Cobrança", []sqlc.ListProjectsWithGroupRow{project(payAPI, acmeID, "Pagamentos & Cobrança")}, rows, now)

	var buf bytes.Buffer
	if err := WritePDF(&buf, r); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(buf.Bytes(), []byte("%PDF-")) {
		t.Fatalf("output is not a PDF: %q", buf.Bytes()[:min(16, buf.Len())])
	}
}

func TestBuildTrendBucketsByMondayWeek(t *testing.T) {
	// now is Thursday 2026-11-26, so the 12-week window starts Monday 2026-09-07.
	start := time.Date(2026, 9, 7, 0, 0, 0, 0, time.UTC)

	openedNow := finding(payAPI, acmeID, sqlc.FindingStatusOpen, sqlc.SeverityHigh)
	openedNow.FirstSeenAt = now

	dismissedNow := finding(payAPI, acmeID, sqlc.FindingStatusNotApplicable, sqlc.SeverityLow)
	dismissedNow.FirstSeenAt = now

	firstWeek := finding(payAPI, acmeID, sqlc.FindingStatusOpen, sqlc.SeverityHigh)
	firstWeek.FirstSeenAt = start

	beforeWindow := finding(payAPI, acmeID, sqlc.FindingStatusOpen, sqlc.SeverityHigh)
	beforeWindow.FirstSeenAt = start.Add(-time.Second)

	fixed := finding(payAPI, acmeID, sqlc.FindingStatusResolved, sqlc.SeverityHigh)
	fixed.FirstSeenAt = time.Date(2026, 11, 10, 9, 0, 0, 0, time.UTC)
	fixed.ResolvedAt = ptr(time.Date(2026, 11, 24, 9, 0, 0, 0, time.UTC))

	r := Build("Acme", []sqlc.ListProjectsWithGroupRow{project(payAPI, acmeID, "Acme")},
		[]sqlc.ListReportFindingsRow{openedNow, dismissedNow, firstWeek, beforeWindow, fixed}, now)

	if len(r.Trend) != TrendWeeks || !r.Trend[0].WeekStart.Equal(start) || !r.Trend[11].WeekStart.Equal(time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("unexpected trend weeks: %+v", r.Trend)
	}
	opened := 0
	for _, w := range r.Trend {
		opened += w.Opened
	}
	if opened != 4 || r.Trend[0].Opened != 1 || r.Trend[9].Opened != 1 || r.Trend[11].Opened != 2 || r.Trend[11].Resolved != 1 {
		t.Fatalf("unexpected trend counts: %+v", r.Trend)
	}
}
