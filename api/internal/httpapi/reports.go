package httpapi

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"golang.org/x/text/unicode/norm"

	"warden/api/internal/reports"
	"warden/api/internal/store/sqlc"
)

func (s *Server) handleReportSummary(w http.ResponseWriter, r *http.Request) {
	report, ok := s.buildReport(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleReportExport(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	if format != "csv" && format != "pdf" {
		writeError(w, http.StatusBadRequest, "Formato inválido: use csv ou pdf")
		return
	}
	report, ok := s.buildReport(w, r)
	if !ok {
		return
	}

	// Render into a buffer so a rendering failure still yields a proper error response.
	var buf bytes.Buffer
	var err error
	contentType := "text/csv; charset=utf-8"
	if format == "pdf" {
		contentType = "application/pdf"
		err = reports.WritePDF(&buf, report)
	} else {
		err = reports.WriteCSV(&buf, report)
	}
	if err != nil {
		s.logger.Error("gerar relatório", "format", format, "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao gerar relatório")
		return
	}

	filename := fmt.Sprintf("warden-report-%s-%s.%s", slugify(report.Scope), report.GeneratedAt.UTC().Format(time.DateOnly), format)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

// buildReport scopes the report to projects the principal maintains, optionally
// narrowed to one client (groupId). Readers are refused: the report exposes
// accepted-risk justifications meant for maintainers and auditors.
func (s *Server) buildReport(w http.ResponseWriter, r *http.Request) (reports.Report, bool) {
	ctx := r.Context()
	p, _ := principalFromContext(ctx)
	if !p.IsMaintainerSomewhere() {
		writeError(w, http.StatusForbidden, "Relatórios exigem papel de maintainer ou admin")
		return reports.Report{}, false
	}

	var groupID *uuid.UUID
	if raw := r.URL.Query().Get("groupId"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "groupId inválido")
			return reports.Report{}, false
		}
		groupID = &id
	}

	allProjects, err := s.store.Queries.ListProjectsWithGroup(ctx)
	if err != nil {
		s.logger.Error("listar projetos para relatório", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao gerar relatório")
		return reports.Report{}, false
	}
	scoped := make([]sqlc.ListProjectsWithGroupRow, 0, len(allProjects))
	ids := make([]uuid.UUID, 0, len(allProjects))
	for _, proj := range allProjects {
		if groupID != nil && proj.GroupID != *groupID {
			continue
		}
		if p.CanMaintainProject(proj.OrganizationID, proj.GroupID, proj.ID) {
			scoped = append(scoped, proj)
			ids = append(ids, proj.ID)
		}
	}

	scope := "All clients"
	if groupID != nil {
		if len(scoped) == 0 {
			writeError(w, http.StatusNotFound, "Cliente não encontrado")
			return reports.Report{}, false
		}
		scope = scoped[0].GroupName
	}

	now := time.Now().UTC()
	rows, err := s.store.Queries.ListReportFindings(ctx, sqlc.ListReportFindingsParams{
		ProjectIds: ids,
		Since:      reports.Since(now),
	})
	if err != nil {
		s.logger.Error("listar findings para relatório", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao gerar relatório")
		return reports.Report{}, false
	}
	return reports.Build(scope, scoped, rows, now), true
}

func slugify(s string) string {
	var b strings.Builder
	dash := false
	// NFD splits "á" into "a" plus a combining accent, which is then dropped.
	for _, r := range norm.NFD.String(strings.ToLower(s)) {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	out := strings.TrimSuffix(b.String(), "-")
	if out == "" {
		return "report"
	}
	return out
}
