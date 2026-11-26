package reports

import (
	"encoding/csv"
	"io"
	"strconv"
	"strings"
	"time"
)

// WriteCSV writes the report as a spreadsheet-friendly CSV with two sections
// (summary by client and accepted risks) separated by a blank line.
func WriteCSV(w io.Writer, r Report) error {
	cw := csv.NewWriter(w)
	rows := [][]string{
		{"Warden executive report"},
		{"Scope", cell(r.Scope)},
		{"Generated at", r.GeneratedAt.UTC().Format(time.RFC3339)},
		{"MTTR window (days)", strconv.Itoa(r.MTTRWindowDays)},
		{},
		{"Summary by client"},
		{"Client", "Projects", "Open in production", "KEV", "Critical", "High", "Medium", "Low",
			"SLA tracked", "SLA overdue", "Within SLA (%)", "MTTR (days)", "Accepted risks",
			"Accepted expiring in " + strconv.Itoa(r.ExpiringSoonDays) + " days", "Accepted expired"},
	}
	for _, c := range r.Clients {
		rows = append(rows, metricsRow(cell(c.Name), c.Metrics))
	}
	rows = append(rows, metricsRow("Total", r.Totals), []string{}, []string{"Accepted risks"},
		[]string{"Client", "Project", "Package", "Version", "Advisory", "Severity", "KEV", "Justification", "Decided by", "Expires at"})
	for _, a := range r.AcceptedRisks {
		expires := ""
		if a.ExpiresAt != nil {
			expires = a.ExpiresAt.UTC().Format(time.DateOnly)
		}
		rows = append(rows, []string{
			cell(a.ClientName), cell(a.ProjectName), cell(a.Package), cell(a.Version), cell(a.AdvisoryID),
			string(a.Severity), yesNo(a.InKEV), cell(a.Justification), cell(a.DecidedBy), expires,
		})
	}
	if err := cw.WriteAll(rows); err != nil {
		return err
	}
	return cw.Error()
}

func metricsRow(label string, m Metrics) []string {
	mttr := ""
	if m.MTTRDays != nil {
		mttr = strconv.FormatFloat(*m.MTTRDays, 'f', 1, 64)
	}
	return []string{
		label, strconv.Itoa(m.Projects), strconv.Itoa(m.OpenProduction), strconv.Itoa(m.KEV),
		strconv.Itoa(m.Critical), strconv.Itoa(m.High), strconv.Itoa(m.Medium), strconv.Itoa(m.Low),
		strconv.Itoa(m.SLATracked), strconv.Itoa(m.SLAOverdue), strconv.Itoa(m.WithinSLAPct), mttr,
		strconv.Itoa(m.AcceptedRisks), strconv.Itoa(m.AcceptedExpiringSoon), strconv.Itoa(m.AcceptedExpired),
	}
}

// cell neutralizes user-controlled text that spreadsheets would evaluate as a
// formula (CSV injection), since these files are opened in Excel by clients.
func cell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
