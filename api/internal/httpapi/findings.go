package httpapi

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"warden/api/internal/evaluator"
	"warden/api/internal/sources"
	"warden/api/internal/store/sqlc"
)

type findingRecordDTO struct {
	ID                  uuid.UUID          `json:"id"`
	OrganizationID      uuid.UUID          `json:"organizationId"`
	ProjectID           uuid.UUID          `json:"projectId"`
	PackageKey          string             `json:"packageKey"`
	PackageVersionID    uuid.UUID          `json:"packageVersionId"`
	CanonicalAdvisoryID string             `json:"canonicalAdvisoryId"`
	AdvisoryID          uuid.UUID          `json:"advisoryId"`
	Status              sqlc.FindingStatus `json:"status"`
	FirstSeenAt         time.Time          `json:"firstSeenAt"`
	ResolvedAt          *time.Time         `json:"resolvedAt"`
	DueAt               *time.Time         `json:"dueAt"`
	AcceptedExpiresAt   *time.Time         `json:"acceptedExpiresAt"`
	DecidedBy           *string            `json:"decidedBy"`
	Justification       *string            `json:"justification"`
	ExternalIssueUrl    *string            `json:"externalIssueUrl"`
}

func toFindingRecordDTO(f sqlc.Finding) findingRecordDTO {
	return findingRecordDTO{
		ID:                  f.ID,
		OrganizationID:      f.OrganizationID,
		ProjectID:           f.ProjectID,
		PackageKey:          f.PackageKey,
		PackageVersionID:    f.PackageVersionID,
		CanonicalAdvisoryID: f.CanonicalAdvisoryID,
		AdvisoryID:          f.AdvisoryID,
		Status:              f.Status,
		FirstSeenAt:         f.FirstSeenAt,
		ResolvedAt:          f.ResolvedAt,
		DueAt:               f.DueAt,
		AcceptedExpiresAt:   f.AcceptedExpiresAt,
		DecidedBy:           f.DecidedBy,
		Justification:       f.Justification,
		ExternalIssueUrl:    f.ExternalIssueUrl,
	}
}

func float32PtrToFloat64Ptr(v *float32) *float64 {
	if v == nil {
		return nil
	}
	f := float64(*v)
	return &f
}

func (s *Server) handleListFindings(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var params sqlc.ListFindingsEnrichedParams

	if raw := q.Get("projectId"); raw != "" {
		pid, err := uuid.Parse(raw)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"total": 0, "findings": []any{}})
			return
		}
		params.ProjectID = &pid
	}

	statusParam := q.Get("status")
	if statusParam == "" {
		st := sqlc.FindingStatusOpen
		params.Status = &st
	} else if statusParam != "all" {
		st := sqlc.FindingStatus(statusParam)
		switch st {
		case sqlc.FindingStatusOpen, sqlc.FindingStatusResolved, sqlc.FindingStatusAccepted, sqlc.FindingStatusNotApplicable, sqlc.FindingStatusWithdrawn:
			params.Status = &st
		default:
			writeJSON(w, http.StatusOK, map[string]any{"total": 0, "findings": []any{}})
			return
		}
	}

	if sevParam := q.Get("severity"); sevParam != "" {
		sev := sqlc.Severity(sevParam)
		switch sev {
		case sqlc.SeverityCritical, sqlc.SeverityHigh, sqlc.SeverityMedium, sqlc.SeverityLow, sqlc.SeverityUnknown:
			params.Severity = &sev
		default:
			writeJSON(w, http.StatusOK, map[string]any{"total": 0, "findings": []any{}})
			return
		}
	}

	if isDevParam := q.Get("isDev"); isDevParam == "true" || isDevParam == "false" {
		v := isDevParam == "true"
		params.IsDev = &v
	}

	if q.Get("inKev") == "true" {
		v := true
		params.InKev = &v
	}

	if search := strings.TrimSpace(q.Get("search")); search != "" {
		params.Search = &search
	}

	ctx := r.Context()
	p, _ := principalFromContext(ctx)
	allProjects, err := s.store.Queries.ListProjectsWithGroup(ctx)
	if err != nil {
		s.logger.Error("listar projetos visíveis", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao listar achados")
		return
	}
	visibleProjectIDs := make(map[uuid.UUID]struct{}, len(allProjects))
	for _, proj := range allProjects {
		if p.CanReadProject(proj.OrganizationID, proj.GroupID, proj.ID) {
			visibleProjectIDs[proj.ID] = struct{}{}
		}
	}

	rawRows, err := s.store.Queries.ListFindingsEnriched(ctx, params)
	if err != nil {
		s.logger.Error("listar findings", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao listar achados")
		return
	}
	rows := make([]sqlc.ListFindingsEnrichedRow, 0, len(rawRows))
	for _, row := range rawRows {
		if _, ok := visibleProjectIDs[row.ProjectID]; ok {
			rows = append(rows, row)
		}
	}

	type eventSummary struct {
		Date string `json:"date"`
		Text string `json:"text"`
	}
	eventsByFinding := make(map[uuid.UUID][]eventSummary)
	if len(rows) > 0 {
		ids := make([]uuid.UUID, len(rows))
		for i, row := range rows {
			ids[i] = row.ID
		}
		events, err := s.store.Queries.ListFindingEventsByFindingIDs(ctx, ids)
		if err != nil {
			s.logger.Error("listar eventos de findings", "error", err)
			writeError(w, http.StatusInternalServerError, "Erro ao listar achados")
			return
		}
		for _, ev := range events {
			text := ev.EventType
			if ev.Note != nil && *ev.Note != "" {
				text = *ev.Note
			} else if ev.ToStatus != nil {
				text = ev.EventType + " → " + string(*ev.ToStatus)
			}
			eventsByFinding[ev.FindingID] = append(eventsByFinding[ev.FindingID], eventSummary{
				Date: ev.CreatedAt.UTC().Format(time.RFC3339Nano),
				Text: text,
			})
		}
	}

	type pkgDTO struct {
		PURL         string  `json:"purl"`
		Ecosystem    string  `json:"ecosystem"`
		Name         string  `json:"name"`
		Version      string  `json:"version"`
		FixedVersion *string `json:"fixedVersion"`
	}
	type compDTO struct {
		IsDirect     bool    `json:"isDirect"`
		IsDev        bool    `json:"isDev"`
		ManifestPath string  `json:"manifestPath"`
		IntroducedBy *string `json:"introducedBy"`
	}
	type advDTO struct {
		CanonicalID string        `json:"canonicalId"`
		Aliases     []string      `json:"aliases"`
		Title       string        `json:"title"`
		Summary     string        `json:"summary"`
		Severity    sqlc.Severity `json:"severity"`
		CVSSScore   *float32      `json:"cvssScore"`
		CVSSVector  *string       `json:"cvssVector"`
		EPSS        *float32      `json:"epss"`
		InKEV       bool          `json:"inKev"`
		PublishedAt *time.Time    `json:"publishedAt"`
		SourceURL   *string       `json:"sourceUrl"`
	}
	type findingItemDTO struct {
		ID                uuid.UUID          `json:"id"`
		ProjectID         uuid.UUID          `json:"projectId"`
		ProjectName       string             `json:"projectName"`
		Status            sqlc.FindingStatus `json:"status"`
		FirstSeenAt       time.Time          `json:"firstSeenAt"`
		ResolvedAt        *time.Time         `json:"resolvedAt"`
		DueAt             *time.Time         `json:"dueAt"`
		AcceptedExpiresAt *time.Time         `json:"acceptedExpiresAt"`
		DecidedBy         *string            `json:"decidedBy"`
		Justification     *string            `json:"justification"`
		ExternalIssueUrl  *string            `json:"externalIssueUrl"`
		Events            []eventSummary     `json:"events"`
		Package           pkgDTO             `json:"package"`
		Component         compDTO            `json:"component"`
		Advisory          advDTO             `json:"advisory"`
	}

	items := make([]findingItemDTO, 0, len(rows))
	for _, r := range rows {
		evs := eventsByFinding[r.ID]
		if evs == nil {
			evs = []eventSummary{}
		}
		aliases := r.Aliases
		if aliases == nil {
			aliases = []string{}
		}
		items = append(items, findingItemDTO{
			ID:                r.ID,
			ProjectID:         r.ProjectID,
			ProjectName:       r.ProjectName,
			Status:            r.Status,
			FirstSeenAt:       r.FirstSeenAt,
			ResolvedAt:        r.ResolvedAt,
			DueAt:             r.DueAt,
			AcceptedExpiresAt: r.AcceptedExpiresAt,
			DecidedBy:         r.DecidedBy,
			Justification:     r.Justification,
			ExternalIssueUrl:  r.ExternalIssueUrl,
			Events:            evs,
			Package: pkgDTO{
				PURL:         r.Purl,
				Ecosystem:    r.Ecosystem,
				Name:         r.PkgName,
				Version:      r.PkgVersion,
				FixedVersion: r.FixedVersion,
			},
			Component: compDTO{
				IsDirect:     r.IsDirect,
				IsDev:        r.IsDev,
				ManifestPath: r.ManifestPath,
				IntroducedBy: r.IntroducedBy,
			},
			Advisory: advDTO{
				CanonicalID: r.CanonicalID,
				Aliases:     aliases,
				Title:       r.AdvTitle,
				Summary:     r.AdvSummary,
				Severity:    r.Severity,
				CVSSScore:   r.CvssScore,
				CVSSVector:  r.CvssVector,
				EPSS:        r.Epss,
				InKEV:       r.InKev,
				PublishedAt: r.PublishedAt,
				SourceURL:   r.SourceUrl,
			},
		})
	}

	slices.SortFunc(items, func(a, b findingItemDTO) int {
		return evaluator.CompareFindingPriority(
			evaluator.PrioritizableFinding{
				InKEV:    a.Advisory.InKEV,
				Severity: sources.Severity(a.Advisory.Severity),
				EPSS:     float32PtrToFloat64Ptr(a.Advisory.EPSS),
				IsDev:    a.Component.IsDev,
			},
			evaluator.PrioritizableFinding{
				InKEV:    b.Advisory.InKEV,
				Severity: sources.Severity(b.Advisory.Severity),
				EPSS:     float32PtrToFloat64Ptr(b.Advisory.EPSS),
				IsDev:    b.Component.IsDev,
			},
		)
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"total":    len(items),
		"findings": items,
	})
}

func (s *Server) handleGetFinding(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Achado não encontrado")
		return
	}
	ctx := r.Context()

	row, err := s.store.Queries.GetFindingDetailByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Achado não encontrado")
		return
	}
	if err != nil {
		s.logger.Error("buscar detalhe de achado", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao buscar achado")
		return
	}
	if proj, err := s.store.Queries.GetProjectByID(ctx, row.ProjectID); err == nil {
		if p, ok := principalFromContext(ctx); ok && !p.CanReadProject(proj.OrganizationID, proj.GroupID, proj.ID) {
			writeError(w, http.StatusForbidden, "Sem permissão para acessar este achado")
			return
		}
	}

	eventsRows, err := s.store.Queries.ListFindingEventsByFindingIDDesc(ctx, id)
	if err != nil {
		s.logger.Error("buscar eventos do achado", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao buscar achado")
		return
	}

	type eventDTO struct {
		ID             uuid.UUID           `json:"id"`
		OrganizationID uuid.UUID           `json:"organizationId"`
		FindingID      uuid.UUID           `json:"findingId"`
		EventType      string              `json:"eventType"`
		FromStatus     *sqlc.FindingStatus `json:"fromStatus"`
		ToStatus       *sqlc.FindingStatus `json:"toStatus"`
		Note           *string             `json:"note"`
		CreatedAt      time.Time           `json:"createdAt"`
	}
	events := make([]eventDTO, 0, len(eventsRows))
	for _, ev := range eventsRows {
		events = append(events, eventDTO{
			ID:             ev.ID,
			OrganizationID: ev.OrganizationID,
			FindingID:      ev.FindingID,
			EventType:      ev.EventType,
			FromStatus:     ev.FromStatus,
			ToStatus:       ev.ToStatus,
			Note:           ev.Note,
			CreatedAt:      ev.CreatedAt,
		})
	}

	aliases := row.Aliases
	if aliases == nil {
		aliases = []string{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"finding": findingRecordDTO{
			ID:                  row.ID,
			OrganizationID:      row.OrganizationID,
			ProjectID:           row.ProjectID,
			PackageKey:          row.PackageKey,
			PackageVersionID:    row.PackageVersionID,
			CanonicalAdvisoryID: row.CanonicalAdvisoryID,
			AdvisoryID:          row.AdvisoryID,
			Status:              row.Status,
			FirstSeenAt:         row.FirstSeenAt,
			ResolvedAt:          row.ResolvedAt,
			DueAt:               row.DueAt,
			AcceptedExpiresAt:   row.AcceptedExpiresAt,
			DecidedBy:           row.DecidedBy,
			Justification:       row.Justification,
			ExternalIssueUrl:    row.ExternalIssueUrl,
		},
		"project": map[string]any{
			"id":   row.ProjectID,
			"name": row.ProjectName,
		},
		"package": map[string]any{
			"id":           row.PackageVersionID,
			"purl":         row.Purl,
			"ecosystem":    row.Ecosystem,
			"name":         row.PkgName,
			"version":      row.PkgVersion,
			"fixedVersion": row.FixedVersion,
		},
		"advisory": map[string]any{
			"id":          row.AdvisoryID,
			"canonicalId": row.CanonicalID,
			"aliases":     aliases,
			"title":       row.AdvTitle,
			"summary":     row.AdvSummary,
			"severity":    row.Severity,
			"cvssVector":  row.CvssVector,
			"cvssScore":   row.CvssScore,
			"epss":        row.Epss,
			"inKev":       row.InKev,
			"publishedAt": row.PublishedAt,
			"modifiedAt":  row.ModifiedAt,
			"withdrawnAt": row.WithdrawnAt,
			"source":      row.AdvSource,
			"sourceUrl":   row.SourceUrl,
			"license":     row.License,
		},
		"events": events,
	})
}

func (s *Server) handlePatchFinding(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Achado não encontrado")
		return
	}

	var body struct {
		Status            *string                `json:"status"`
		Justification     *string                `json:"justification"`
		AcceptedExpiresAt *string                `json:"acceptedExpiresAt"`
		DecidedBy         *string                `json:"decidedBy"`
		Note              *string                `json:"note"`
		ExternalIssueUrl  optionalNullableString `json:"externalIssueUrl"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Payload inválido")
		return
	}

	ctx := r.Context()
	existing, err := s.store.Queries.GetFindingByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Achado não encontrado")
		return
	}
	if err != nil {
		s.logger.Error("buscar achado", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao atualizar achado")
		return
	}

	p, _ := principalFromContext(ctx)
	proj, err := s.store.Queries.GetProjectByID(ctx, existing.ProjectID)
	if err != nil {
		s.logger.Error("buscar projeto do achado", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao atualizar achado")
		return
	}
	if !p.CanMaintainProject(proj.OrganizationID, proj.GroupID, proj.ID) {
		writeError(w, http.StatusForbidden, "Sem permissão para triar achados deste projeto")
		return
	}

	actorName := strings.TrimSpace(p.User.Name)
	if actorName == "" {
		actorName = p.User.Email
	}
	actorUserID := p.User.ID

	// Caso 1: vincular/desvincular ticket externo
	if body.ExternalIssueUrl.Set && body.Status == nil {
		var issueURL *string
		if body.ExternalIssueUrl.Value != nil {
			trimmed := strings.TrimSpace(*body.ExternalIssueUrl.Value)
			u, err := url.Parse(trimmed)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				writeError(w, http.StatusBadRequest, "URL do ticket inválida")
				return
			}
			issueURL = &trimmed
		}
		updated, err := s.store.Queries.UpdateFindingExternalIssue(ctx, sqlc.UpdateFindingExternalIssueParams{
			ID:               id,
			ExternalIssueUrl: issueURL,
		})
		if err != nil {
			s.logger.Error("atualizar ticket do achado", "error", err)
			writeError(w, http.StatusInternalServerError, "Erro ao atualizar achado")
			return
		}

		actorSuffix := ""
		if actorName != "" {
			actorSuffix = " (" + actorName + ")"
		}
		evType := "ticket_unlinked"
		note := "Ticket externo desvinculado" + actorSuffix + "."
		if issueURL != nil {
			evType = "ticket_linked"
			note = "Ticket externo vinculado" + actorSuffix + ": " + *issueURL
		}
		st := existing.Status
		_ = s.store.Queries.CreateFindingEvent(ctx, sqlc.CreateFindingEventParams{
			OrganizationID: existing.OrganizationID,
			FindingID:      existing.ID,
			ActorUserID:    &actorUserID,
			EventType:      evType,
			FromStatus:     &st,
			ToStatus:       &st,
			Note:           &note,
		})
		writeJSON(w, http.StatusOK, map[string]any{"finding": toFindingRecordDTO(updated)})
		return
	}

	// Caso 2: triagem (accepted | not_applicable | open)
	if body.Status == nil {
		writeError(w, http.StatusBadRequest, "Payload inválido")
		return
	}

	var params sqlc.UpdateFindingTriageParams
	params.ID = id
	var eventNote *string

	actor := actorName

	switch *body.Status {
	case "accepted":
		if body.Justification == nil || len(*body.Justification) < 5 {
			writeError(w, http.StatusBadRequest, "Justificativa obrigatória")
			return
		}
		if body.AcceptedExpiresAt == nil {
			writeError(w, http.StatusBadRequest, "Data de expiração obrigatória")
			return
		}
		exp, err := time.Parse(time.RFC3339Nano, *body.AcceptedExpiresAt)
		if err != nil {
			exp, err = time.Parse(time.RFC3339, *body.AcceptedExpiresAt)
			if err != nil {
				writeError(w, http.StatusBadRequest, "Data de expiração inválida")
				return
			}
		}
		params.Status = sqlc.FindingStatusAccepted
		params.Justification = body.Justification
		params.AcceptedExpiresAt = &exp
		params.DecidedBy = &actor
		eventNote = body.Justification

	case "not_applicable":
		if body.Justification == nil || len(*body.Justification) < 5 {
			writeError(w, http.StatusBadRequest, "Justificativa obrigatória")
			return
		}
		params.Status = sqlc.FindingStatusNotApplicable
		params.Justification = body.Justification
		params.AcceptedExpiresAt = nil
		params.DecidedBy = &actor
		eventNote = body.Justification

	case "open":
		params.Status = sqlc.FindingStatusOpen
		params.AcceptedExpiresAt = nil
		eventNote = body.Note

	default:
		writeError(w, http.StatusBadRequest, "Payload inválido")
		return
	}

	updated, err := s.store.Queries.UpdateFindingTriage(ctx, params)
	if err != nil {
		s.logger.Error("atualizar triagem do achado", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao atualizar achado")
		return
	}

	fromSt := existing.Status
	toSt := params.Status
	_ = s.store.Queries.CreateFindingEvent(ctx, sqlc.CreateFindingEventParams{
		OrganizationID: existing.OrganizationID,
		FindingID:      existing.ID,
		ActorUserID:    &actorUserID,
		EventType:      "triage_" + string(params.Status),
		FromStatus:     &fromSt,
		ToStatus:       &toSt,
		Note:           eventNote,
	})

	writeJSON(w, http.StatusOK, map[string]any{"finding": toFindingRecordDTO(updated)})
}
