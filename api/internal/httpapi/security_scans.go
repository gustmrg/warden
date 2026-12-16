package httpapi

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"warden/api/internal/secscan"
	"warden/api/internal/store/sqlc"
)

type securityScanRunDTO struct {
	ID                uuid.UUID               `json:"id"`
	OrganizationID    uuid.UUID               `json:"organizationId"`
	ProjectID         uuid.UUID               `json:"projectId"`
	ProjectName       string                  `json:"projectName"`
	TargetID          *uuid.UUID              `json:"targetId"`
	TargetName        *string                 `json:"targetName"`
	TargetURL         *string                 `json:"targetUrl"`
	TriggeredByUserID *uuid.UUID              `json:"triggeredByUserId"`
	Source            sqlc.SecurityScanSource `json:"source"`
	ToolName          string                  `json:"toolName"`
	ToolVersion       string                  `json:"toolVersion"`
	Status            sqlc.SecurityScanStatus `json:"status"`
	CommitSHA         *string                 `json:"commitSha"`
	Summary           *string                 `json:"summary"`
	ErrorMessage      *string                 `json:"errorMessage"`
	LogTail           *string                 `json:"logTail,omitempty"`
	FindingsTotal     int32                   `json:"findingsTotal"`
	FindingsNew       int32                   `json:"findingsNew"`
	FindingsResolved  int32                   `json:"findingsResolved"`
	StartedAt         *time.Time              `json:"startedAt"`
	FinishedAt        *time.Time              `json:"finishedAt"`
	CreatedAt         time.Time               `json:"createdAt"`
	UpdatedAt         time.Time               `json:"updatedAt"`
}

type securityFindingEventDTO struct {
	ID          uuid.UUID           `json:"id"`
	ActorUserID *uuid.UUID          `json:"actorUserId"`
	EventType   string              `json:"eventType"`
	FromStatus  *sqlc.FindingStatus `json:"fromStatus"`
	ToStatus    *sqlc.FindingStatus `json:"toStatus"`
	Note        *string             `json:"note"`
	CreatedAt   time.Time           `json:"createdAt"`
}

type securityFindingDTO struct {
	ID                uuid.UUID                    `json:"id"`
	OrganizationID    uuid.UUID                    `json:"organizationId"`
	ProjectID         uuid.UUID                    `json:"projectId"`
	ProjectName       string                       `json:"projectName,omitempty"`
	TargetID          *uuid.UUID                   `json:"targetId"`
	TargetName        *string                      `json:"targetName,omitempty"`
	TargetURL         *string                      `json:"targetUrl,omitempty"`
	LastScanRunID     *uuid.UUID                   `json:"lastScanRunId"`
	Source            sqlc.SecurityScanSource      `json:"source"`
	ToolName          string                       `json:"toolName"`
	Category          sqlc.SecurityFindingCategory `json:"category"`
	Fingerprint       string                       `json:"fingerprint"`
	RuleID            string                       `json:"ruleId"`
	Title             string                       `json:"title"`
	Description       string                       `json:"description"`
	Severity          sqlc.Severity                `json:"severity"`
	CWEID             *string                      `json:"cweId"`
	OWASPCategory     *string                      `json:"owaspCategory"`
	Location          string                       `json:"location"`
	Method            *string                      `json:"method"`
	EvidenceRedacted  *string                      `json:"evidenceRedacted"`
	Remediation       *string                      `json:"remediation"`
	Status            sqlc.FindingStatus           `json:"status"`
	FirstSeenAt       time.Time                    `json:"firstSeenAt"`
	LastSeenAt        time.Time                    `json:"lastSeenAt"`
	ResolvedAt        *time.Time                   `json:"resolvedAt"`
	AcceptedExpiresAt *time.Time                   `json:"acceptedExpiresAt"`
	DecidedBy         *string                      `json:"decidedBy"`
	Justification     *string                      `json:"justification"`
	ExternalIssueUrl  *string                      `json:"externalIssueUrl"`
	Events            []securityFindingEventDTO    `json:"events,omitempty"`
}

func parseSecurityFindingCategory(raw string) (sqlc.SecurityFindingCategory, bool) {
	cat := sqlc.SecurityFindingCategory(strings.ToLower(strings.TrimSpace(raw)))
	switch cat {
	case sqlc.SecurityFindingCategoryDast,
		sqlc.SecurityFindingCategorySast,
		sqlc.SecurityFindingCategorySecret,
		sqlc.SecurityFindingCategoryMisconfig,
		sqlc.SecurityFindingCategoryPosture:
		return cat, true
	default:
		return "", false
	}
}

func parseSecurityScanSource(raw string) (sqlc.SecurityScanSource, bool) {
	src := sqlc.SecurityScanSource(strings.ToLower(strings.TrimSpace(raw)))
	switch src {
	case sqlc.SecurityScanSourceSarif,
		sqlc.SecurityScanSourceHttpTls,
		sqlc.SecurityScanSourceZapBaseline,
		sqlc.SecurityScanSourceZapApi:
		return src, true
	default:
		return "", false
	}
}

func parseSecurityScanStatus(raw string) (sqlc.SecurityScanStatus, bool) {
	st := sqlc.SecurityScanStatus(strings.ToLower(strings.TrimSpace(raw)))
	switch st {
	case sqlc.SecurityScanStatusQueued,
		sqlc.SecurityScanStatusRunning,
		sqlc.SecurityScanStatusSucceeded,
		sqlc.SecurityScanStatusFailed,
		sqlc.SecurityScanStatusCancelled:
		return st, true
	default:
		return "", false
	}
}

func toSecurityFindingDTO(f sqlc.SecurityFinding, projectName string, events []securityFindingEventDTO) securityFindingDTO {
	return securityFindingDTO{
		ID:                f.ID,
		OrganizationID:    f.OrganizationID,
		ProjectID:         f.ProjectID,
		ProjectName:       projectName,
		TargetID:          f.TargetID,
		LastScanRunID:     f.LastScanRunID,
		Source:            f.Source,
		ToolName:          f.ToolName,
		Category:          f.Category,
		Fingerprint:       f.Fingerprint,
		RuleID:            f.RuleID,
		Title:             f.Title,
		Description:       f.Description,
		Severity:          f.Severity,
		CWEID:             f.CweID,
		OWASPCategory:     f.OwaspCategory,
		Location:          f.Location,
		Method:            f.Method,
		EvidenceRedacted:  f.EvidenceRedacted,
		Remediation:       f.Remediation,
		Status:            f.Status,
		FirstSeenAt:       f.FirstSeenAt,
		LastSeenAt:        f.LastSeenAt,
		ResolvedAt:        f.ResolvedAt,
		AcceptedExpiresAt: f.AcceptedExpiresAt,
		DecidedBy:         f.DecidedBy,
		Justification:     f.Justification,
		ExternalIssueUrl:  f.ExternalIssueUrl,
		Events:            events,
	}
}

func (s *Server) handleIngestSARIF(w http.ResponseWriter, r *http.Request) {
	tokenRow, ok := s.authenticateIngestToken(w, r)
	if !ok {
		return
	}

	var categoryOverride sqlc.SecurityFindingCategory
	if rawCat := strings.TrimSpace(r.URL.Query().Get("category")); rawCat != "" {
		cat, valid := parseSecurityFindingCategory(rawCat)
		if !valid {
			writeError(w, http.StatusBadRequest, "Invalid category query parameter (expected dast, sast, secret, misconfig, or posture)")
			return
		}
		categoryOverride = cat
	}

	defer r.Body.Close()
	limited := http.MaxBytesReader(w, r.Body, maxIngestBodyBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "Payload exceeds the 25 MiB limit")
			return
		}
		writeError(w, http.StatusBadRequest, "Failed to read request body")
		return
	}

	var commitSHA *string
	if c := strings.TrimSpace(r.Header.Get("X-Commit")); c != "" {
		commitSHA = &c
	}

	results, err := s.secscan.IngestSARIF(r.Context(), secscan.IngestSARIFInput{
		OrganizationID:   tokenRow.OrganizationID,
		ProjectID:        tokenRow.ProjectID,
		Source:           sqlc.SecurityScanSourceSarif,
		CommitSHA:        commitSHA,
		CategoryOverride: categoryOverride,
		Payload:          body,
	})
	if err != nil {
		if strings.Contains(err.Error(), "SARIF") {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		s.logger.Error("ingest sarif", "projectId", tokenRow.ProjectID, "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to process SARIF report")
		return
	}

	s.NotifyUpdate(tokenRow.OrganizationID, "security_scan_ingested", &tokenRow.ProjectID)
	writeJSON(w, http.StatusCreated, map[string]any{
		"projectId": tokenRow.ProjectID,
		"runs":      results,
	})
}

func (s *Server) handleListSecurityScans(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var params sqlc.ListSecurityScanRunsParams

	if raw := strings.TrimSpace(q.Get("projectId")); raw != "" {
		pid, err := uuid.Parse(raw)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"total": 0, "scans": []any{}})
			return
		}
		params.ProjectID = &pid
	}
	if raw := strings.TrimSpace(q.Get("targetId")); raw != "" {
		tid, err := uuid.Parse(raw)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"total": 0, "scans": []any{}})
			return
		}
		params.TargetID = &tid
	}
	if raw := strings.TrimSpace(q.Get("source")); raw != "" {
		src, ok := parseSecurityScanSource(raw)
		if !ok {
			writeJSON(w, http.StatusOK, map[string]any{"total": 0, "scans": []any{}})
			return
		}
		params.Source = &src
	}
	if raw := strings.TrimSpace(q.Get("status")); raw != "" {
		st, ok := parseSecurityScanStatus(raw)
		if !ok {
			writeJSON(w, http.StatusOK, map[string]any{"total": 0, "scans": []any{}})
			return
		}
		params.Status = &st
	}

	ctx := r.Context()
	p, _ := principalFromContext(ctx)
	allProjects, err := s.store.Queries.ListProjectsWithGroup(ctx)
	if err != nil {
		s.logger.Error("list visible projects for security scans", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list security scans")
		return
	}
	visible := make(map[uuid.UUID]struct{}, len(allProjects))
	for _, proj := range allProjects {
		if p.CanReadProject(proj.OrganizationID, proj.GroupID, proj.ID) {
			visible[proj.ID] = struct{}{}
		}
	}

	rows, err := s.store.Queries.ListSecurityScanRuns(ctx, params)
	if err != nil {
		s.logger.Error("list security scan runs", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list security scans")
		return
	}

	items := make([]securityScanRunDTO, 0, len(rows))
	for _, row := range rows {
		if _, ok := visible[row.ProjectID]; !ok {
			continue
		}
		items = append(items, securityScanRunDTO{
			ID:                row.ID,
			OrganizationID:    row.OrganizationID,
			ProjectID:         row.ProjectID,
			ProjectName:       row.ProjectName,
			TargetID:          row.TargetID,
			TargetName:        row.TargetName,
			TargetURL:         row.TargetUrl,
			TriggeredByUserID: row.TriggeredByUserID,
			Source:            row.Source,
			ToolName:          row.ToolName,
			ToolVersion:       row.ToolVersion,
			Status:            row.Status,
			CommitSHA:         row.CommitSha,
			Summary:           row.Summary,
			ErrorMessage:      row.ErrorMessage,
			LogTail:           row.LogTail,
			FindingsTotal:     row.FindingsTotal,
			FindingsNew:       row.FindingsNew,
			FindingsResolved:  row.FindingsResolved,
			StartedAt:         row.StartedAt,
			FinishedAt:        row.FinishedAt,
			CreatedAt:         row.CreatedAt,
			UpdatedAt:         row.UpdatedAt,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"total": len(items),
		"scans": items,
	})
}

func (s *Server) handleGetSecurityScan(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Security scan not found")
		return
	}

	ctx := r.Context()
	row, err := s.store.Queries.GetSecurityScanRunByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Security scan not found")
		return
	}
	if err != nil {
		s.logger.Error("get security scan run", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to fetch security scan")
		return
	}

	p, _ := principalFromContext(ctx)
	proj, err := s.store.Queries.GetProjectByID(ctx, row.ProjectID)
	if err != nil {
		s.logger.Error("get security scan project", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to fetch security scan")
		return
	}
	if !p.CanReadProject(proj.OrganizationID, proj.GroupID, proj.ID) {
		writeError(w, http.StatusNotFound, "Security scan not found")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"scan": securityScanRunDTO{
			ID:                row.ID,
			OrganizationID:    row.OrganizationID,
			ProjectID:         row.ProjectID,
			ProjectName:       row.ProjectName,
			TargetID:          row.TargetID,
			TargetName:        row.TargetName,
			TargetURL:         row.TargetUrl,
			TriggeredByUserID: row.TriggeredByUserID,
			Source:            row.Source,
			ToolName:          row.ToolName,
			ToolVersion:       row.ToolVersion,
			Status:            row.Status,
			CommitSHA:         row.CommitSha,
			Summary:           row.Summary,
			ErrorMessage:      row.ErrorMessage,
			LogTail:           row.LogTail,
			FindingsTotal:     row.FindingsTotal,
			FindingsNew:       row.FindingsNew,
			FindingsResolved:  row.FindingsResolved,
			StartedAt:         row.StartedAt,
			FinishedAt:        row.FinishedAt,
			CreatedAt:         row.CreatedAt,
			UpdatedAt:         row.UpdatedAt,
		},
	})
}

func (s *Server) handleListSecurityFindings(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var params sqlc.ListSecurityFindingsEnrichedParams

	if raw := strings.TrimSpace(q.Get("projectId")); raw != "" {
		pid, err := uuid.Parse(raw)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"total": 0, "findings": []any{}})
			return
		}
		params.ProjectID = &pid
	}
	if raw := strings.TrimSpace(q.Get("targetId")); raw != "" {
		tid, err := uuid.Parse(raw)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"total": 0, "findings": []any{}})
			return
		}
		params.TargetID = &tid
	}

	statusParam := strings.TrimSpace(q.Get("status"))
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

	if sevParam := strings.TrimSpace(q.Get("severity")); sevParam != "" {
		sev := sqlc.Severity(sevParam)
		switch sev {
		case sqlc.SeverityCritical, sqlc.SeverityHigh, sqlc.SeverityMedium, sqlc.SeverityLow, sqlc.SeverityUnknown:
			params.Severity = &sev
		default:
			writeJSON(w, http.StatusOK, map[string]any{"total": 0, "findings": []any{}})
			return
		}
	}

	if catParam := strings.TrimSpace(q.Get("category")); catParam != "" {
		cat, ok := parseSecurityFindingCategory(catParam)
		if !ok {
			writeJSON(w, http.StatusOK, map[string]any{"total": 0, "findings": []any{}})
			return
		}
		params.Category = &cat
	}

	if srcParam := strings.TrimSpace(q.Get("source")); srcParam != "" {
		src, ok := parseSecurityScanSource(srcParam)
		if !ok {
			writeJSON(w, http.StatusOK, map[string]any{"total": 0, "findings": []any{}})
			return
		}
		params.Source = &src
	}

	if search := strings.TrimSpace(q.Get("search")); search != "" {
		params.Search = &search
	}

	ctx := r.Context()
	p, _ := principalFromContext(ctx)
	allProjects, err := s.store.Queries.ListProjectsWithGroup(ctx)
	if err != nil {
		s.logger.Error("list visible projects for security findings", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list security findings")
		return
	}
	visible := make(map[uuid.UUID]struct{}, len(allProjects))
	for _, proj := range allProjects {
		if p.CanReadProject(proj.OrganizationID, proj.GroupID, proj.ID) {
			visible[proj.ID] = struct{}{}
		}
	}

	rawRows, err := s.store.Queries.ListSecurityFindingsEnriched(ctx, params)
	if err != nil {
		s.logger.Error("list security findings", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list security findings")
		return
	}

	items := make([]securityFindingDTO, 0, len(rawRows))
	for _, row := range rawRows {
		if _, ok := visible[row.ProjectID]; !ok {
			continue
		}
		items = append(items, securityFindingDTO{
			ID:                row.ID,
			OrganizationID:    row.OrganizationID,
			ProjectID:         row.ProjectID,
			ProjectName:       row.ProjectName,
			TargetID:          row.TargetID,
			TargetName:        row.TargetName,
			TargetURL:         row.TargetUrl,
			LastScanRunID:     row.LastScanRunID,
			Source:            row.Source,
			ToolName:          row.ToolName,
			Category:          row.Category,
			Fingerprint:       row.Fingerprint,
			RuleID:            row.RuleID,
			Title:             row.Title,
			Description:       row.Description,
			Severity:          row.Severity,
			CWEID:             row.CweID,
			OWASPCategory:     row.OwaspCategory,
			Location:          row.Location,
			Method:            row.Method,
			EvidenceRedacted:  row.EvidenceRedacted,
			Remediation:       row.Remediation,
			Status:            row.Status,
			FirstSeenAt:       row.FirstSeenAt,
			LastSeenAt:        row.LastSeenAt,
			ResolvedAt:        row.ResolvedAt,
			AcceptedExpiresAt: row.AcceptedExpiresAt,
			DecidedBy:         row.DecidedBy,
			Justification:     row.Justification,
			ExternalIssueUrl:  row.ExternalIssueUrl,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"total":    len(items),
		"findings": items,
	})
}

func (s *Server) handleGetSecurityFinding(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Security finding not found")
		return
	}

	ctx := r.Context()
	row, err := s.store.Queries.GetSecurityFindingDetailByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Security finding not found")
		return
	}
	if err != nil {
		s.logger.Error("get security finding detail", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to fetch security finding")
		return
	}

	p, _ := principalFromContext(ctx)
	proj, err := s.store.Queries.GetProjectByID(ctx, row.ProjectID)
	if err != nil {
		s.logger.Error("get security finding project", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to fetch security finding")
		return
	}
	if !p.CanReadProject(proj.OrganizationID, proj.GroupID, proj.ID) {
		writeError(w, http.StatusNotFound, "Security finding not found")
		return
	}

	eventRows, err := s.store.Queries.ListSecurityFindingEventsByFindingIDDesc(ctx, id)
	if err != nil {
		s.logger.Error("list security finding events", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to fetch security finding")
		return
	}
	events := make([]securityFindingEventDTO, 0, len(eventRows))
	for _, ev := range eventRows {
		events = append(events, securityFindingEventDTO{
			ID:          ev.ID,
			ActorUserID: ev.ActorUserID,
			EventType:   ev.EventType,
			FromStatus:  ev.FromStatus,
			ToStatus:    ev.ToStatus,
			Note:        ev.Note,
			CreatedAt:   ev.CreatedAt,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"finding": securityFindingDTO{
			ID:                row.ID,
			OrganizationID:    row.OrganizationID,
			ProjectID:         row.ProjectID,
			ProjectName:       row.ProjectName,
			TargetID:          row.TargetID,
			TargetName:        row.TargetName,
			TargetURL:         row.TargetUrl,
			LastScanRunID:     row.LastScanRunID,
			Source:            row.Source,
			ToolName:          row.ToolName,
			Category:          row.Category,
			Fingerprint:       row.Fingerprint,
			RuleID:            row.RuleID,
			Title:             row.Title,
			Description:       row.Description,
			Severity:          row.Severity,
			CWEID:             row.CweID,
			OWASPCategory:     row.OwaspCategory,
			Location:          row.Location,
			Method:            row.Method,
			EvidenceRedacted:  row.EvidenceRedacted,
			Remediation:       row.Remediation,
			Status:            row.Status,
			FirstSeenAt:       row.FirstSeenAt,
			LastSeenAt:        row.LastSeenAt,
			ResolvedAt:        row.ResolvedAt,
			AcceptedExpiresAt: row.AcceptedExpiresAt,
			DecidedBy:         row.DecidedBy,
			Justification:     row.Justification,
			ExternalIssueUrl:  row.ExternalIssueUrl,
			Events:            events,
		},
	})
}

func (s *Server) handlePatchSecurityFinding(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Security finding not found")
		return
	}

	var body struct {
		Status            *string                `json:"status"`
		Justification     *string                `json:"justification"`
		AcceptedExpiresAt *string                `json:"acceptedExpiresAt"`
		Note              *string                `json:"note"`
		ExternalIssueUrl  optionalNullableString `json:"externalIssueUrl"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}

	ctx := r.Context()
	existing, err := s.store.Queries.GetSecurityFindingByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Security finding not found")
		return
	}
	if err != nil {
		s.logger.Error("get security finding", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update security finding")
		return
	}

	p, _ := principalFromContext(ctx)
	proj, err := s.store.Queries.GetProjectByID(ctx, existing.ProjectID)
	if err != nil {
		s.logger.Error("get security finding project", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update security finding")
		return
	}
	if !p.CanMaintainProject(proj.OrganizationID, proj.GroupID, proj.ID) {
		writeError(w, http.StatusForbidden, "No permission to triage security findings in this project")
		return
	}

	actorName := strings.TrimSpace(p.User.Name)
	if actorName == "" {
		actorName = p.User.Email
	}
	actorUserID := p.User.ID

	if body.ExternalIssueUrl.Set && body.Status == nil {
		var issueURL *string
		if body.ExternalIssueUrl.Value != nil {
			trimmed := strings.TrimSpace(*body.ExternalIssueUrl.Value)
			u, err := url.Parse(trimmed)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				writeError(w, http.StatusBadRequest, "Invalid ticket URL")
				return
			}
			issueURL = &trimmed
		}
		updated, err := s.store.Queries.UpdateSecurityFindingExternalIssue(ctx, sqlc.UpdateSecurityFindingExternalIssueParams{
			ID:               id,
			ExternalIssueUrl: issueURL,
		})
		if err != nil {
			s.logger.Error("update security finding external issue", "error", err)
			writeError(w, http.StatusInternalServerError, "Failed to update security finding")
			return
		}
		evType := "ticket_unlinked"
		note := "External ticket unlinked"
		if issueURL != nil {
			evType = "ticket_linked"
			note = "External ticket linked: " + *issueURL
		}
		st := existing.Status
		_ = s.store.Queries.CreateSecurityFindingEvent(ctx, sqlc.CreateSecurityFindingEventParams{
			OrganizationID: existing.OrganizationID,
			FindingID:      existing.ID,
			ActorUserID:    &actorUserID,
			EventType:      evType,
			FromStatus:     &st,
			ToStatus:       &st,
			Note:           &note,
		})
		s.NotifyUpdate(existing.OrganizationID, "security_finding_updated", &existing.ProjectID)
		writeJSON(w, http.StatusOK, map[string]any{"finding": toSecurityFindingDTO(updated, proj.Name, nil)})
		return
	}

	if body.Status == nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}

	var params sqlc.UpdateSecurityFindingTriageParams
	params.ID = id
	var eventNote *string
	actor := actorName

	switch *body.Status {
	case "accepted":
		if body.Justification == nil || len(strings.TrimSpace(*body.Justification)) < 5 {
			writeError(w, http.StatusBadRequest, "Justification is required (at least 5 characters)")
			return
		}
		if body.AcceptedExpiresAt == nil {
			writeError(w, http.StatusBadRequest, "Expiration date is required")
			return
		}
		exp, err := time.Parse(time.RFC3339Nano, *body.AcceptedExpiresAt)
		if err != nil {
			exp, err = time.Parse(time.RFC3339, *body.AcceptedExpiresAt)
			if err != nil {
				writeError(w, http.StatusBadRequest, "Invalid expiration date")
				return
			}
		}
		params.Status = sqlc.FindingStatusAccepted
		params.Justification = body.Justification
		params.AcceptedExpiresAt = &exp
		params.DecidedBy = &actor
		eventNote = body.Justification

	case "not_applicable":
		if body.Justification == nil || len(strings.TrimSpace(*body.Justification)) < 5 {
			writeError(w, http.StatusBadRequest, "Justification is required (at least 5 characters)")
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
		writeError(w, http.StatusBadRequest, "Invalid status")
		return
	}

	updated, err := s.store.Queries.UpdateSecurityFindingTriage(ctx, params)
	if err != nil {
		s.logger.Error("update security finding triage", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update security finding")
		return
	}

	fromSt := existing.Status
	toSt := params.Status
	_ = s.store.Queries.CreateSecurityFindingEvent(ctx, sqlc.CreateSecurityFindingEventParams{
		OrganizationID: existing.OrganizationID,
		FindingID:      existing.ID,
		ActorUserID:    &actorUserID,
		EventType:      "triage_" + string(params.Status),
		FromStatus:     &fromSt,
		ToStatus:       &toSt,
		Note:           eventNote,
	})

	s.NotifyUpdate(existing.OrganizationID, "security_finding_updated", &existing.ProjectID)
	writeJSON(w, http.StatusOK, map[string]any{"finding": toSecurityFindingDTO(updated, proj.Name, nil)})
}

func (s *Server) handleCancelSecurityScan(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Security scan not found")
		return
	}

	ctx := r.Context()
	row, err := s.store.Queries.GetSecurityScanRunByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Security scan not found")
		return
	}
	if err != nil {
		s.logger.Error("get security scan for cancel", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to cancel security scan")
		return
	}

	p, _ := principalFromContext(ctx)
	proj, err := s.store.Queries.GetProjectByID(ctx, row.ProjectID)
	if err != nil {
		s.logger.Error("get project for scan cancel", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to cancel security scan")
		return
	}
	if !p.CanMaintainProject(proj.OrganizationID, proj.GroupID, proj.ID) {
		writeError(w, http.StatusForbidden, "No permission to cancel security scans in this project")
		return
	}

	updated, err := s.secscan.CancelScan(ctx, id)
	if errors.Is(err, secscan.ErrScanNotFound) {
		writeError(w, http.StatusNotFound, "Security scan not found")
		return
	}
	if errors.Is(err, secscan.ErrScanNotCancellable) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		s.logger.Error("cancel security scan", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to cancel security scan")
		return
	}

	s.NotifyUpdate(updated.OrganizationID, "security_scan_updated", &updated.ProjectID)
	writeJSON(w, http.StatusOK, map[string]any{
		"scan": securityScanRunDTO{
			ID:                updated.ID,
			OrganizationID:    updated.OrganizationID,
			ProjectID:         updated.ProjectID,
			ProjectName:       proj.Name,
			TargetID:          updated.TargetID,
			TargetName:        row.TargetName,
			TargetURL:         row.TargetUrl,
			TriggeredByUserID: updated.TriggeredByUserID,
			Source:            updated.Source,
			ToolName:          updated.ToolName,
			ToolVersion:       updated.ToolVersion,
			Status:            updated.Status,
			CommitSHA:         updated.CommitSha,
			Summary:           updated.Summary,
			ErrorMessage:      updated.ErrorMessage,
			LogTail:           updated.LogTail,
			FindingsTotal:     updated.FindingsTotal,
			FindingsNew:       updated.FindingsNew,
			FindingsResolved:  updated.FindingsResolved,
			StartedAt:         updated.StartedAt,
			FinishedAt:        updated.FinishedAt,
			CreatedAt:         updated.CreatedAt,
			UpdatedAt:         updated.UpdatedAt,
		},
	})
}

func (s *Server) handleWorkerClaimSecurityScan(w http.ResponseWriter, r *http.Request) {
	job, err := s.secscan.ClaimNextScan(r.Context(), s.secrets)
	if err != nil {
		s.logger.Error("worker claim security scan", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to claim security scan")
		return
	}
	if job == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	s.NotifyUpdate(job.OrganizationID, "security_scan_updated", &job.ProjectID)
	writeJSON(w, http.StatusOK, map[string]any{"job": job})
}

func (s *Server) handleWorkerUpdateSecurityScan(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Security scan not found")
		return
	}

	var body struct {
		Status       string  `json:"status"`
		Summary      *string `json:"summary"`
		ErrorMessage *string `json:"errorMessage"`
		LogTail      *string `json:"logTail"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}
	status, ok := parseSecurityScanStatus(body.Status)
	if !ok {
		writeError(w, http.StatusBadRequest, "Invalid security scan status")
		return
	}

	updated, err := s.secscan.UpdateScanProgress(r.Context(), id, status, body.Summary, body.ErrorMessage, body.LogTail)
	if errors.Is(err, secscan.ErrScanNotFound) {
		writeError(w, http.StatusNotFound, "Security scan not found")
		return
	}
	if err != nil {
		s.logger.Error("worker update security scan", "scanId", id, "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update security scan")
		return
	}
	s.NotifyUpdate(updated.OrganizationID, "security_scan_updated", &updated.ProjectID)
	writeJSON(w, http.StatusOK, map[string]any{"id": updated.ID, "status": updated.Status})
}

func (s *Server) handleWorkerSecurityScanStatus(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Security scan not found")
		return
	}
	row, err := s.store.Queries.GetSecurityScanRunStatus(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Security scan not found")
		return
	}
	if err != nil {
		s.logger.Error("worker security scan status", "scanId", id, "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to get security scan status")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": row.ID, "status": row.Status})
}

func (s *Server) handleWorkerSubmitSecurityScanReport(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Security scan not found")
		return
	}

	defer r.Body.Close()
	limited := http.MaxBytesReader(w, r.Body, maxIngestBodyBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "Payload exceeds the 25 MiB limit")
			return
		}
		writeError(w, http.StatusBadRequest, "Failed to read request body")
		return
	}

	var logTail *string
	if h := r.Header.Get("X-Warden-Log-Tail"); h != "" {
		logTail = &h
	}

	result, err := s.secscan.CompleteScanWithSARIF(r.Context(), id, body, logTail)
	if errors.Is(err, secscan.ErrScanNotFound) {
		writeError(w, http.StatusNotFound, "Security scan not found")
		return
	}
	if errors.Is(err, secscan.ErrScanNotActive) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		if strings.Contains(err.Error(), "SARIF") {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		s.logger.Error("worker submit security scan report", "scanId", id, "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to ingest security scan report")
		return
	}

	row, _ := s.store.Queries.GetSecurityScanRunByID(r.Context(), id)
	s.NotifyUpdate(row.OrganizationID, "security_scan_completed", &row.ProjectID)
	writeJSON(w, http.StatusOK, map[string]any{"scan": result})
}
