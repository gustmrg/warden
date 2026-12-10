package httpapi

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"warden/api/internal/auth"
	"warden/api/internal/remediation"
	"warden/api/internal/store/sqlc"
)

type remediationRunDTO struct {
	ID                uuid.UUID                 `json:"id"`
	ProjectID         uuid.UUID                 `json:"projectId"`
	ProjectName       string                    `json:"projectName"`
	AgentProfileID    *uuid.UUID                `json:"agentProfileId"`
	AgentProfileName  *string                   `json:"agentProfileName"`
	AgentModel        *string                   `json:"agentModel"`
	AgentPreset       *sqlc.AgentPreset         `json:"agentPreset"`
	AgentCLIBinary    *string                   `json:"agentCliBinary"`
	TriggeredByUserID *uuid.UUID                `json:"triggeredByUserId"`
	TriggeredByName   *string                   `json:"triggeredByName"`
	ScopeType         sqlc.RemediationScopeType `json:"scopeType"`
	PackageKey        string                    `json:"packageKey"`
	Status            sqlc.RemediationStatus    `json:"status"`
	BaseBranch        string                    `json:"baseBranch"`
	BranchName        string                    `json:"branchName"`
	OpenAsDraft       bool                      `json:"openAsDraft"`
	WorkspacePath     *string                   `json:"workspacePath"`
	CommitSHA         *string                   `json:"commitSha"`
	PRURL             *string                   `json:"prUrl"`
	PRNumber          *int32                    `json:"prNumber"`
	Summary           *string                   `json:"summary"`
	ErrorMessage      *string                   `json:"errorMessage"`
	PromptSnapshot    string                    `json:"promptSnapshot,omitempty"`
	LogTail           *string                   `json:"logTail,omitempty"`
	LogTruncated      bool                      `json:"logTruncated"`
	Usage             *remediation.RunUsage     `json:"usage,omitempty"`
	Report            *remediation.RunReport    `json:"report,omitempty"`
	FindingIDs        []uuid.UUID               `json:"findingIds"`
	Findings          []remediation.RunFinding  `json:"findings,omitempty"`
	StartedAt         *time.Time                `json:"startedAt"`
	FinishedAt        *time.Time                `json:"finishedAt"`
	CreatedAt         time.Time                 `json:"createdAt"`
	UpdatedAt         time.Time                 `json:"updatedAt"`
}

func displayActorName(name, email *string) *string {
	if name != nil && strings.TrimSpace(*name) != "" {
		v := strings.TrimSpace(*name)
		return &v
	}
	if email != nil && strings.TrimSpace(*email) != "" {
		v := strings.TrimSpace(*email)
		return &v
	}
	return nil
}

func toRemediationRunDTO(d remediation.RunDetail, includeVerbose bool) remediationRunDTO {
	fids := d.FindingIDs
	if fids == nil {
		fids = []uuid.UUID{}
	}
	agentName, agentModel, agentPreset, agentBinary := d.Agent()
	dto := remediationRunDTO{
		ID:                d.Run.ID,
		ProjectID:         d.Run.ProjectID,
		ProjectName:       d.ProjectName,
		AgentProfileID:    d.Run.AgentProfileID,
		AgentProfileName:  agentName,
		AgentModel:        agentModel,
		AgentPreset:       agentPreset,
		AgentCLIBinary:    agentBinary,
		TriggeredByUserID: d.Run.TriggeredByUserID,
		TriggeredByName:   displayActorName(d.TriggeredByName, d.TriggeredByEmail),
		ScopeType:         d.Run.ScopeType,
		PackageKey:        d.Run.PackageKey,
		Status:            d.Run.Status,
		BaseBranch:        d.Run.BaseBranch,
		BranchName:        d.Run.BranchName,
		OpenAsDraft:       d.Run.OpenAsDraft,
		WorkspacePath:     d.Run.WorkspacePath,
		CommitSHA:         d.Run.CommitSha,
		PRURL:             d.Run.PrUrl,
		PRNumber:          d.Run.PrNumber,
		Summary:           d.Run.Summary,
		ErrorMessage:      d.Run.ErrorMessage,
		LogTruncated:      d.Run.LogTruncated,
		Usage:             d.Usage(),
		FindingIDs:        fids,
		StartedAt:         d.Run.StartedAt,
		FinishedAt:        d.Run.FinishedAt,
		CreatedAt:         d.Run.CreatedAt,
		UpdatedAt:         d.Run.UpdatedAt,
	}
	if includeVerbose {
		dto.PromptSnapshot = d.Run.PromptSnapshot
		dto.LogTail = d.Run.LogTail
		dto.Report = d.Report()
		dto.Findings = d.Findings
	}
	return dto
}

func writeRemediationError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, remediation.ErrProjectNotFound),
		errors.Is(err, remediation.ErrFindingNotFound),
		errors.Is(err, remediation.ErrRunNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, remediation.ErrRunConflict),
		errors.Is(err, remediation.ErrProjectRunConflict),
		errors.Is(err, remediation.ErrRunNotCancellable),
		errors.Is(err, remediation.ErrRunNotActive):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, remediation.ErrGitHubAppToken):
		writeError(w, http.StatusBadGateway, err.Error())
	case errors.Is(err, remediation.ErrEncryptionNotReady):
		writeError(w, http.StatusServiceUnavailable, err.Error())
	case errors.Is(err, remediation.ErrInvalidScope),
		errors.Is(err, remediation.ErrMissingRepo),
		errors.Is(err, remediation.ErrUnsupportedHost),
		errors.Is(err, remediation.ErrMissingWriteCredential),
		errors.Is(err, remediation.ErrMissingAgentProfile),
		errors.Is(err, remediation.ErrAgentProfileDisabled),
		errors.Is(err, remediation.ErrInvalidStatus),
		errors.Is(err, remediation.ErrInvalidLogChunk):
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "Remediation request failed")
	}
}

func (s *Server) handleTriggerRemediation(w http.ResponseWriter, r *http.Request) {
	projectID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	}

	ctx := r.Context()
	proj, err := s.store.Queries.GetProjectByID(ctx, projectID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	}
	if err != nil {
		s.logger.Error("get project for remediation", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to load project")
		return
	}

	p, ok := principalFromContext(ctx)
	if ok && !p.CanMaintainProject(proj.OrganizationID, proj.GroupID, proj.ID) {
		writeError(w, http.StatusForbidden, "Maintainer or admin role required to trigger automated remediation")
		return
	}

	var body struct {
		ScopeType      string  `json:"scopeType"`
		FindingID      *string `json:"findingId"`
		PackageKey     *string `json:"packageKey"`
		AgentProfileID *string `json:"agentProfileId"`
		BaseBranch     *string `json:"baseBranch"`
		OpenAsDraft    *bool   `json:"openAsDraft"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}

	scope := sqlc.RemediationScopeType(strings.TrimSpace(body.ScopeType))
	if scope == "" {
		scope = sqlc.RemediationScopeTypeFinding
	}

	var findingID *uuid.UUID
	if body.FindingID != nil && strings.TrimSpace(*body.FindingID) != "" {
		parsed, err := uuid.Parse(strings.TrimSpace(*body.FindingID))
		if err != nil {
			writeError(w, http.StatusBadRequest, "Invalid findingId")
			return
		}
		findingID = &parsed
	}

	var agentProfileID *uuid.UUID
	if body.AgentProfileID != nil && strings.TrimSpace(*body.AgentProfileID) != "" {
		parsed, err := uuid.Parse(strings.TrimSpace(*body.AgentProfileID))
		if err != nil {
			writeError(w, http.StatusBadRequest, "Invalid agentProfileId")
			return
		}
		agentProfileID = &parsed
	}

	var baseBranch *string
	if body.BaseBranch != nil {
		valid, ok := validateGitBranchName(body.BaseBranch)
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid baseBranch")
			return
		}
		baseBranch = valid
	}

	var actorID *uuid.UUID
	if ok && p.User.ID != uuid.Nil {
		id := p.User.ID
		actorID = &id
	}

	detail, err := s.remediation.Trigger(ctx, remediation.TriggerInput{
		ProjectID:      projectID,
		TriggeredByID:  actorID,
		ScopeType:      scope,
		FindingID:      findingID,
		PackageKey:     body.PackageKey,
		AgentProfileID: agentProfileID,
		BaseBranch:     baseBranch,
		OpenAsDraft:    body.OpenAsDraft,
	})
	if err != nil {
		if !errors.Is(err, remediation.ErrRunConflict) && !errors.Is(err, remediation.ErrProjectRunConflict) {
			s.logger.Warn("trigger remediation rejected", "projectId", projectID, "error", err)
		}
		writeRemediationError(w, err)
		return
	}

	writeJSON(w, http.StatusAccepted, map[string]any{
		"run": toRemediationRunDTO(detail, true),
	})
}

func (s *Server) handleListRemediations(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()

	var params sqlc.ListRemediationRunsParams
	params.Limit = 50
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		if n, err := strconv.Atoi(rawLimit); err == nil && n > 0 {
			if n > 200 {
				n = 200
			}
			params.Limit = int32(n)
		}
	}

	if rawProj := strings.TrimSpace(q.Get("projectId")); rawProj != "" {
		pid, err := uuid.Parse(rawProj)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"runs": []any{}})
			return
		}
		params.ProjectID = &pid
	}

	if rawFinding := strings.TrimSpace(q.Get("findingId")); rawFinding != "" {
		fid, err := uuid.Parse(rawFinding)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"runs": []any{}})
			return
		}
		params.FindingID = &fid
	}

	if rawStatus := strings.TrimSpace(q.Get("status")); rawStatus != "" {
		st := sqlc.RemediationStatus(rawStatus)
		switch st {
		case sqlc.RemediationStatusQueued,
			sqlc.RemediationStatusCloning,
			sqlc.RemediationStatusRunning,
			sqlc.RemediationStatusVerifying,
			sqlc.RemediationStatusOpeningPr,
			sqlc.RemediationStatusSucceeded,
			sqlc.RemediationStatusNoChanges,
			sqlc.RemediationStatusFailed,
			sqlc.RemediationStatusCancelled:
			params.Status = &st
		default:
			writeJSON(w, http.StatusOK, map[string]any{"runs": []any{}})
			return
		}
	}

	rows, err := s.store.Queries.ListRemediationRuns(ctx, params)
	if err != nil {
		s.logger.Error("list remediation runs", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list remediation runs")
		return
	}

	p, _ := principalFromContext(ctx)
	visible := make([]sqlc.ListRemediationRunsRow, 0, len(rows))
	runIDs := make([]uuid.UUID, 0, len(rows))
	for _, row := range rows {
		if !p.CanReadProject(row.OrganizationID, row.ProjectGroupID, row.ProjectID) {
			continue
		}
		visible = append(visible, row)
		runIDs = append(runIDs, row.ID)
	}

	findingsByRun := make(map[uuid.UUID][]uuid.UUID, len(runIDs))
	if len(runIDs) > 0 {
		links, err := s.store.Queries.ListRemediationRunFindingIDs(ctx, runIDs)
		if err != nil {
			s.logger.Error("list remediation run findings", "error", err)
			writeError(w, http.StatusInternalServerError, "Failed to list remediation runs")
			return
		}
		for _, link := range links {
			findingsByRun[link.RunID] = append(findingsByRun[link.RunID], link.FindingID)
		}
	}

	runs := make([]remediationRunDTO, 0, len(visible))
	for _, row := range visible {
		runs = append(runs, toRemediationRunDTO(remediation.RunDetail{
			Run: sqlc.RemediationRun{
				ID:                row.ID,
				OrganizationID:    row.OrganizationID,
				ProjectID:         row.ProjectID,
				AgentProfileID:    row.AgentProfileID,
				TriggeredByUserID: row.TriggeredByUserID,
				ScopeType:         row.ScopeType,
				PackageKey:        row.PackageKey,
				Status:            row.Status,
				BaseBranch:        row.BaseBranch,
				BranchName:        row.BranchName,
				OpenAsDraft:       row.OpenAsDraft,
				WorkspacePath:     row.WorkspacePath,
				CommitSha:         row.CommitSha,
				PrUrl:             row.PrUrl,
				PrNumber:          row.PrNumber,
				Summary:           row.Summary,
				ErrorMessage:      row.ErrorMessage,
				StartedAt:         row.StartedAt,
				FinishedAt:        row.FinishedAt,
				CreatedAt:         row.CreatedAt,
				UpdatedAt:         row.UpdatedAt,
				AgentName:         row.AgentName,
				AgentModel:        row.AgentModel,
				AgentPreset:       row.AgentPreset,
				AgentCliBinary:    row.AgentCliBinary,
				InputTokens:       row.InputTokens,
				OutputTokens:      row.OutputTokens,
				CacheReadTokens:   row.CacheReadTokens,
				CacheWriteTokens:  row.CacheWriteTokens,
				TotalTokens:       row.TotalTokens,
				CostUsd:           row.CostUsd,
				LogTruncated:      row.LogTruncated,
			},
			ProjectName:           row.ProjectName,
			ProjectGroupID:        row.ProjectGroupID,
			AgentProfileName:      row.AgentProfileName,
			AgentProfileModel:     row.AgentProfileModel,
			AgentProfilePreset:    row.AgentProfilePreset,
			AgentProfileCLIBinary: row.AgentProfileCliBinary,
			TriggeredByName:       row.TriggeredByName,
			TriggeredByEmail:      row.TriggeredByEmail,
			FindingIDs:            findingsByRun[row.ID],
		}, false))
	}

	writeJSON(w, http.StatusOK, map[string]any{"runs": runs})
}

func (s *Server) handleGetRemediation(w http.ResponseWriter, r *http.Request) {
	runID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Remediation run not found")
		return
	}

	ctx := r.Context()
	detail, err := s.remediation.GetByID(ctx, runID)
	if err != nil {
		writeRemediationError(w, err)
		return
	}

	if p, ok := principalFromContext(ctx); ok && !p.CanReadProject(detail.Run.OrganizationID, detail.ProjectGroupID, detail.Run.ProjectID) {
		writeError(w, http.StatusForbidden, "No permission to view this remediation run")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"run": toRemediationRunDTO(detail, true),
	})
}

func (s *Server) handleGetRemediationLogs(w http.ResponseWriter, r *http.Request) {
	runID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Remediation run not found")
		return
	}

	var afterSeq int32
	if raw := strings.TrimSpace(r.URL.Query().Get("afterSeq")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 32)
		if err != nil || parsed < 0 {
			writeError(w, http.StatusBadRequest, "afterSeq must be a non-negative integer")
			return
		}
		afterSeq = int32(parsed)
	}

	ctx := r.Context()
	detail, err := s.remediation.GetByID(ctx, runID)
	if err != nil {
		writeRemediationError(w, err)
		return
	}

	if p, ok := principalFromContext(ctx); ok && !p.CanReadProject(detail.Run.OrganizationID, detail.ProjectGroupID, detail.Run.ProjectID) {
		writeError(w, http.StatusForbidden, "No permission to view this remediation run")
		return
	}

	logs, err := s.remediation.GetLogs(ctx, runID, afterSeq)
	if err != nil {
		s.logger.Error("get remediation logs", "runId", runID, "error", err)
		writeRemediationError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, logs)
}

func (s *Server) handleCancelRemediation(w http.ResponseWriter, r *http.Request) {
	runID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Remediation run not found")
		return
	}

	ctx := r.Context()
	detail, err := s.remediation.GetByID(ctx, runID)
	if err != nil {
		writeRemediationError(w, err)
		return
	}

	p, ok := principalFromContext(ctx)
	if ok && !p.CanMaintainProject(detail.Run.OrganizationID, detail.ProjectGroupID, detail.Run.ProjectID) {
		writeError(w, http.StatusForbidden, "Maintainer or admin role required to cancel remediation runs")
		return
	}

	var actorID *uuid.UUID
	if ok && p.User.ID != uuid.Nil {
		id := p.User.ID
		actorID = &id
	}

	updated, err := s.remediation.Cancel(ctx, runID, actorID)
	if err != nil {
		writeRemediationError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"run": toRemediationRunDTO(updated, true),
	})
}

// requireWorkerAuth authenticates warden worker calls via WARDEN_WORKER_TOKEN or an admin write personal API token.
func (s *Server) requireWorkerAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
		if !strings.HasPrefix(authHeader, "Bearer ") {
			writeError(w, http.StatusUnauthorized, "Worker authentication required")
			return
		}
		rawToken := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		if rawToken == "" {
			writeError(w, http.StatusUnauthorized, "Worker authentication required")
			return
		}

		if s.workerToken != "" && subtle.ConstantTimeCompare([]byte(rawToken), []byte(s.workerToken)) == 1 {
			next(w, r)
			return
		}

		p, err := s.auth.AuthenticateAPIToken(r.Context(), rawToken)
		if err != nil {
			if errors.Is(err, auth.ErrInvalidToken) {
				writeError(w, http.StatusUnauthorized, "Invalid worker credentials")
				return
			}
			s.logger.Error("authenticate worker token", "error", err)
			writeError(w, http.StatusInternalServerError, "Failed to validate worker credentials")
			return
		}
		if !p.IsAdmin() || !p.CanWriteToken() {
			writeError(w, http.StatusForbidden, "Admin write token required for worker endpoints")
			return
		}

		next(w, r.WithContext(withPrincipal(r.Context(), p)))
	}
}

func (s *Server) handleWorkerClaimRemediation(w http.ResponseWriter, r *http.Request) {
	job, err := s.remediation.ClaimNext(r.Context())
	if err != nil {
		s.logger.Error("worker claim remediation", "error", err)
		writeRemediationError(w, err)
		return
	}
	if job == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": job})
}

func (s *Server) handleWorkerRefreshGitHubToken(w http.ResponseWriter, r *http.Request) {
	runID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Remediation run not found")
		return
	}
	token, expiresAt, err := s.remediation.RefreshGitHubToken(r.Context(), runID)
	if err != nil {
		s.logger.Error("worker refresh GitHub token", "runId", runID, "error", err)
		writeRemediationError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "expiresAt": expiresAt})
}

func (s *Server) handleWorkerUpdateRemediation(w http.ResponseWriter, r *http.Request) {
	runID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Remediation run not found")
		return
	}

	var body struct {
		Status        string                 `json:"status"`
		BaseBranch    string                 `json:"baseBranch"`
		BranchName    string                 `json:"branchName"`
		WorkspacePath *string                `json:"workspacePath"`
		CommitSHA     *string                `json:"commitSha"`
		PRURL         *string                `json:"prUrl"`
		PRNumber      *int32                 `json:"prNumber"`
		Summary       *string                `json:"summary"`
		ErrorMessage  *string                `json:"errorMessage"`
		LogTail       *string                `json:"logTail"`
		AgentModel    *string                `json:"agentModel"`
		Usage         *remediation.RunUsage  `json:"usage"`
		Report        *remediation.RunReport `json:"report"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}

	updated, err := s.remediation.UpdateProgress(r.Context(), runID, remediation.ProgressUpdate{
		Status:        sqlc.RemediationStatus(strings.TrimSpace(body.Status)),
		BaseBranch:    body.BaseBranch,
		BranchName:    body.BranchName,
		WorkspacePath: body.WorkspacePath,
		CommitSHA:     body.CommitSHA,
		PRURL:         body.PRURL,
		PRNumber:      body.PRNumber,
		Summary:       body.Summary,
		ErrorMessage:  body.ErrorMessage,
		LogTail:       body.LogTail,
		AgentModel:    body.AgentModel,
		Usage:         body.Usage,
		Report:        body.Report,
	})
	if err != nil {
		writeRemediationError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"run": toRemediationRunDTO(updated, false),
	})
}

func (s *Server) handleWorkerAppendRemediationLog(w http.ResponseWriter, r *http.Request) {
	runID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Remediation run not found")
		return
	}

	var body struct {
		Seq     int32  `json:"seq"`
		Content string `json:"content"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}

	if err := s.remediation.AppendLogChunk(r.Context(), runID, body.Seq, body.Content); err != nil {
		writeRemediationError(w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleWorkerRemediationStatus(w http.ResponseWriter, r *http.Request) {
	runID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Remediation run not found")
		return
	}

	detail, err := s.remediation.GetByID(r.Context(), runID)
	if err != nil {
		writeRemediationError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"id":     detail.Run.ID,
		"status": detail.Run.Status,
	})
}
