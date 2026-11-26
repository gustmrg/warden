package reports

import (
	"fmt"
	"io"
	"strconv"
	"time"

	"codeberg.org/go-pdf/fpdf"
)

const (
	pdfMargin = 12.0
	pdfLineH  = 4.6
	pdfRowPad = 1.6
)

type pdfColumn struct {
	title string
	width float64
	align string
}

type pdfDoc struct {
	*fpdf.Fpdf
	tr func(string) string
}

// WritePDF renders the report as an A4 landscape document with a KPI summary,
// the per-client table, and the accepted-risk register.
func WritePDF(w io.Writer, r Report) error {
	d := pdfDoc{Fpdf: fpdf.New("L", "mm", "A4", "")}
	// Core fonts are cp1252; translate so accented client and project names render.
	d.tr = d.UnicodeTranslatorFromDescriptor("")
	d.SetMargins(pdfMargin, pdfMargin, pdfMargin)
	d.SetAutoPageBreak(false, pdfMargin)
	d.SetCreationDate(r.GeneratedAt)
	d.SetTitle("Warden executive report", true)
	d.SetCreator("Warden", true)
	d.AliasNbPages("")
	d.SetFooterFunc(func() {
		d.SetY(-pdfMargin + 2)
		d.SetFont("Helvetica", "", 8)
		d.SetTextColor(120, 120, 120)
		d.CellFormat(0, 4, fmt.Sprintf("Warden executive report - page %d/{nb}", d.PageNo()), "", 0, "R", false, 0, "")
	})
	d.AddPage()

	d.SetFont("Helvetica", "B", 16)
	d.SetTextColor(20, 20, 20)
	d.CellFormat(0, 8, "Warden executive report", "", 1, "L", false, 0, "")
	d.SetFont("Helvetica", "", 9)
	d.SetTextColor(100, 100, 100)
	d.CellFormat(0, 5, d.tr(fmt.Sprintf("Scope: %s  |  Generated at %s UTC", r.Scope, r.GeneratedAt.UTC().Format("2006-01-02 15:04"))), "", 1, "L", false, 0, "")
	d.Ln(4)

	d.kpis(r)
	d.Ln(6)

	d.section("Summary by client")
	summaryCols := []pdfColumn{
		{"Client", 63, "L"}, {"Projects", 18, "R"}, {"Open in prod.", 24, "R"}, {"KEV", 16, "R"},
		{"Critical", 18, "R"}, {"High", 18, "R"}, {"Medium", 18, "R"}, {"Low", 16, "R"},
		{"SLA overdue", 22, "R"}, {"Within SLA", 22, "R"}, {"MTTR (days)", 20, "R"}, {"Accepted", 18, "R"},
	}
	summary := make([][]string, 0, len(r.Clients)+1)
	for _, c := range r.Clients {
		summary = append(summary, summaryRow(c.Name, c.Metrics))
	}
	summary = append(summary, summaryRow("Total", r.Totals))
	d.table(summaryCols, summary, true)
	d.Ln(6)

	d.section("Accepted risks")
	if len(r.AcceptedRisks) == 0 {
		d.SetFont("Helvetica", "", 9)
		d.SetTextColor(100, 100, 100)
		d.CellFormat(0, 6, "No active accepted risks in this scope.", "", 1, "L", false, 0, "")
	} else {
		riskCols := []pdfColumn{
			{"Client / project", 50, "L"}, {"Package", 45, "L"}, {"Advisory", 34, "L"}, {"Severity", 20, "L"},
			{"Justification", 78, "L"}, {"Decided by", 22, "L"}, {"Expires", 24, "L"},
		}
		risks := make([][]string, 0, len(r.AcceptedRisks))
		for _, a := range r.AcceptedRisks {
			sev := string(a.Severity)
			if a.InKEV {
				sev += " (KEV)"
			}
			expires := "-"
			if a.ExpiresAt != nil {
				expires = a.ExpiresAt.UTC().Format(time.DateOnly)
			}
			risks = append(risks, []string{
				a.ClientName + " / " + a.ProjectName, a.Package + "@" + a.Version, a.AdvisoryID, sev,
				a.Justification, a.DecidedBy, expires,
			})
		}
		d.table(riskCols, risks, false)
	}

	return d.Output(w)
}

func (d pdfDoc) kpis(r Report) {
	mttr := "n/a"
	if r.Totals.MTTRDays != nil {
		mttr = strconv.FormatFloat(*r.Totals.MTTRDays, 'f', 1, 64) + " days"
	}
	items := [][2]string{
		{strconv.Itoa(r.Totals.OpenProduction), "Open in production"},
		{strconv.Itoa(r.Totals.WithinSLAPct) + "%", "Within SLA"},
		{mttr, fmt.Sprintf("Mean time to remediate (%d days)", r.MTTRWindowDays)},
		{strconv.Itoa(r.Totals.AcceptedRisks), fmt.Sprintf("Accepted risks (%d expired, %d expiring in %d days)", r.Totals.AcceptedExpired, r.Totals.AcceptedExpiringSoon, r.ExpiringSoonDays)},
	}
	pageW, _ := d.GetPageSize()
	gap := 4.0
	boxW := (pageW - 2*pdfMargin - gap*float64(len(items)-1)) / float64(len(items))
	y := d.GetY()
	d.SetDrawColor(210, 210, 210)
	for i, it := range items {
		x := pdfMargin + float64(i)*(boxW+gap)
		d.Rect(x, y, boxW, 18, "D")
		d.SetXY(x+3, y+2.5)
		d.SetFont("Helvetica", "B", 14)
		d.SetTextColor(20, 20, 20)
		d.CellFormat(boxW-6, 7, it[0], "", 2, "L", false, 0, "")
		d.SetX(x + 3)
		d.SetFont("Helvetica", "", 8)
		d.SetTextColor(100, 100, 100)
		d.CellFormat(boxW-6, 5, it[1], "", 0, "L", false, 0, "")
	}
	d.SetXY(pdfMargin, y+18)
}

func (d pdfDoc) section(title string) {
	d.ensureSpace(14)
	d.SetFont("Helvetica", "B", 11)
	d.SetTextColor(20, 20, 20)
	d.CellFormat(0, 7, title, "", 1, "L", false, 0, "")
}

func (d pdfDoc) table(cols []pdfColumn, rows [][]string, boldLast bool) {
	d.tableHeader(cols)
	for i, row := range rows {
		bold := boldLast && i == len(rows)-1
		style := ""
		if bold {
			style = "B"
		}
		d.SetFont("Helvetica", style, 8.5)

		cells := make([][]string, len(cols))
		lines := 1
		for j, col := range cols {
			cells[j] = d.SplitText(row[j], col.width)
			lines = max(lines, len(cells[j]))
		}
		h := float64(lines)*pdfLineH + 2*pdfRowPad
		if d.ensureSpace(h) {
			d.tableHeader(cols)
			d.SetFont("Helvetica", style, 8.5)
		}

		y := d.GetY()
		x := pdfMargin
		d.SetTextColor(30, 30, 30)
		for j, col := range cols {
			for k, line := range cells[j] {
				d.SetXY(x, y+pdfRowPad+float64(k)*pdfLineH)
				d.CellFormat(col.width, pdfLineH, d.tr(line), "", 0, col.align, false, 0, "")
			}
			x += col.width
		}
		d.SetDrawColor(225, 225, 225)
		d.Line(pdfMargin, y+h, x, y+h)
		d.SetXY(pdfMargin, y+h)
	}
}

func (d pdfDoc) tableHeader(cols []pdfColumn) {
	d.SetFont("Helvetica", "B", 8)
	d.SetFillColor(242, 242, 242)
	d.SetTextColor(90, 90, 90)
	for i, col := range cols {
		ln := 0
		if i == len(cols)-1 {
			ln = 1
		}
		d.CellFormat(col.width, 7, col.title, "", ln, col.align, true, 0, "")
	}
}

// ensureSpace starts a new page when h does not fit and reports whether it did.
func (d pdfDoc) ensureSpace(h float64) bool {
	_, pageH := d.GetPageSize()
	if d.GetY()+h <= pageH-pdfMargin-4 {
		return false
	}
	d.AddPage()
	return true
}

func summaryRow(label string, m Metrics) []string {
	mttr := "-"
	if m.MTTRDays != nil {
		mttr = strconv.FormatFloat(*m.MTTRDays, 'f', 1, 64)
	}
	return []string{
		label, strconv.Itoa(m.Projects), strconv.Itoa(m.OpenProduction), strconv.Itoa(m.KEV),
		strconv.Itoa(m.Critical), strconv.Itoa(m.High), strconv.Itoa(m.Medium), strconv.Itoa(m.Low),
		strconv.Itoa(m.SLAOverdue), strconv.Itoa(m.WithinSLAPct) + "%", mttr, strconv.Itoa(m.AcceptedRisks),
	}
}
