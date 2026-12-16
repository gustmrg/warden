package httpapi

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"warden/api/internal/posture"
	"warden/api/internal/secscan"
	"warden/api/internal/store/sqlc"
)

type projectTargetDTO struct {
	ID                 uuid.UUID                      `json:"id"`
	OrganizationID     uuid.UUID                      `json:"organizationId"`
	ProjectID          uuid.UUID                      `json:"projectId"`
	Name               string                         `json:"name"`
	URL                string                         `json:"url"`
	Environment        sqlc.TargetEnvironment         `json:"environment"`
	ScanProfile        sqlc.TargetScanProfile         `json:"scanProfile"`
	Enabled            bool                           `json:"enabled"`
	ScheduleEnabled    bool                           `json:"scheduleEnabled"`
	OpenAPIURL         *string                        `json:"openapiUrl"`
	AuthConfigHint     *string                        `json:"authConfigHint"`
	HasAuthConfig      bool                           `json:"hasAuthConfig"`
	VerificationToken  string                         `json:"verificationToken"`
	VerificationRecord string                         `json:"verificationRecord"`
	VerificationMethod *sqlc.TargetVerificationMethod `json:"verificationMethod"`
	VerifiedAt         *time.Time                     `json:"verifiedAt"`
	LastScannedAt      *time.Time                     `json:"lastScannedAt"`
	CreatedAt          time.Time                      `json:"createdAt"`
	UpdatedAt          time.Time                      `json:"updatedAt"`
}

func toProjectTargetDTO(t sqlc.ProjectTarget) projectTargetDTO {
	return projectTargetDTO{
		ID:                 t.ID,
		OrganizationID:     t.OrganizationID,
		ProjectID:          t.ProjectID,
		Name:               t.Name,
		URL:                t.Url,
		Environment:        t.Environment,
		ScanProfile:        t.ScanProfile,
		Enabled:            t.Enabled,
		ScheduleEnabled:    t.ScheduleEnabled,
		OpenAPIURL:         t.OpenapiUrl,
		AuthConfigHint:     t.AuthConfigHint,
		HasAuthConfig:      t.AuthConfigEncrypted != nil && *t.AuthConfigEncrypted != "",
		VerificationToken:  t.VerificationToken,
		VerificationRecord: posture.VerificationPrefix + t.VerificationToken,
		VerificationMethod: t.VerificationMethod,
		VerifiedAt:         t.VerifiedAt,
		LastScannedAt:      t.LastScannedAt,
		CreatedAt:          t.CreatedAt,
		UpdatedAt:          t.UpdatedAt,
	}
}

func generateVerificationToken() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func parseTargetEnvironment(raw string) (sqlc.TargetEnvironment, bool) {
	switch sqlc.TargetEnvironment(strings.ToLower(strings.TrimSpace(raw))) {
	case sqlc.TargetEnvironmentStaging:
		return sqlc.TargetEnvironmentStaging, true
	case sqlc.TargetEnvironmentProduction:
		return sqlc.TargetEnvironmentProduction, true
	default:
		return "", false
	}
}

func parseTargetScanProfile(raw string) (sqlc.TargetScanProfile, bool) {
	switch sqlc.TargetScanProfile(strings.ToLower(strings.TrimSpace(raw))) {
	case sqlc.TargetScanProfileHttpTls:
		return sqlc.TargetScanProfileHttpTls, true
	case sqlc.TargetScanProfileZapBaseline:
		return sqlc.TargetScanProfileZapBaseline, true
	case sqlc.TargetScanProfileZapApi:
		return sqlc.TargetScanProfileZapApi, true
	default:
		return "", false
	}
}

func parseTargetVerificationMethod(raw string) (sqlc.TargetVerificationMethod, bool) {
	switch sqlc.TargetVerificationMethod(strings.ToLower(strings.TrimSpace(raw))) {
	case sqlc.TargetVerificationMethodDnsTxt:
		return sqlc.TargetVerificationMethodDnsTxt, true
	case sqlc.TargetVerificationMethodWellKnown:
		return sqlc.TargetVerificationMethodWellKnown, true
	default:
		return "", false
	}
}

func (s *Server) encryptTargetAuthConfig(auth *posture.AuthConfig) (encrypted *string, hint *string, err error) {
	if auth == nil {
		return nil, nil, nil
	}
	name := strings.TrimSpace(auth.HeaderName)
	val := strings.TrimSpace(auth.HeaderValue)
	if name == "" && val == "" {
		return nil, nil, nil
	}
	if name == "" || val == "" {
		return nil, nil, errors.New("both authConfig.headerName and authConfig.headerValue are required")
	}
	if s.secrets == nil || !s.secrets.Configured() {
		return nil, nil, errors.New("ENCRYPTION_KEY must be configured on the server before storing target authentication headers")
	}
	raw, err := json.Marshal(posture.AuthConfig{HeaderName: name, HeaderValue: val})
	if err != nil {
		return nil, nil, err
	}
	enc, err := s.secrets.Encrypt(string(raw))
	if err != nil {
		return nil, nil, err
	}
	h := name + " header configured"
	return &enc, &h, nil
}

func (s *Server) handleListProjectTargets(w http.ResponseWriter, r *http.Request) {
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
		s.logger.Error("get project for targets", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list project targets")
		return
	}

	p, _ := principalFromContext(ctx)
	if !p.CanReadProject(proj.OrganizationID, proj.GroupID, proj.ID) {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	}

	rows, err := s.store.Queries.ListProjectTargetsByProject(ctx, projectID)
	if err != nil {
		s.logger.Error("list project targets", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list project targets")
		return
	}

	items := make([]projectTargetDTO, 0, len(rows))
	for _, row := range rows {
		items = append(items, toProjectTargetDTO(row))
	}
	writeJSON(w, http.StatusOK, map[string]any{"targets": items})
}

func (s *Server) handleCreateProjectTarget(w http.ResponseWriter, r *http.Request) {
	projectID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	}

	var body struct {
		Name            string              `json:"name"`
		URL             string              `json:"url"`
		Environment     string              `json:"environment"`
		ScanProfile     string              `json:"scanProfile"`
		Enabled         *bool               `json:"enabled"`
		ScheduleEnabled *bool               `json:"scheduleEnabled"`
		OpenAPIURL      *string             `json:"openapiUrl"`
		AuthConfig      *posture.AuthConfig `json:"authConfig"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}

	name := strings.TrimSpace(body.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "Target name is required")
		return
	}
	parsedURL, err := posture.ValidateTargetURL(body.URL)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	env := sqlc.TargetEnvironmentStaging
	if strings.TrimSpace(body.Environment) != "" {
		parsedEnv, ok := parseTargetEnvironment(body.Environment)
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid environment (expected staging or production)")
			return
		}
		env = parsedEnv
	}

	profile := sqlc.TargetScanProfileHttpTls
	if strings.TrimSpace(body.ScanProfile) != "" {
		parsedProfile, ok := parseTargetScanProfile(body.ScanProfile)
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid scanProfile (expected http_tls, zap_baseline, or zap_api)")
			return
		}
		profile = parsedProfile
	}

	var openapiURL *string
	if body.OpenAPIURL != nil && strings.TrimSpace(*body.OpenAPIURL) != "" {
		u, err := posture.ValidateTargetURL(*body.OpenAPIURL)
		if err != nil {
			writeError(w, http.StatusBadRequest, "openapiUrl must be a valid http:// or https:// URL")
			return
		}
		s := u.String()
		openapiURL = &s
	}

	ctx := r.Context()
	proj, err := s.store.Queries.GetProjectByID(ctx, projectID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	}
	if err != nil {
		s.logger.Error("get project for target create", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to create target")
		return
	}

	p, _ := principalFromContext(ctx)
	if !p.CanMaintainProject(proj.OrganizationID, proj.GroupID, proj.ID) {
		writeError(w, http.StatusForbidden, "No permission to manage targets for this project")
		return
	}

	authEnc, authHint, err := s.encryptTargetAuthConfig(body.AuthConfig)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	token, err := generateVerificationToken()
	if err != nil {
		s.logger.Error("generate verification token", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to create target")
		return
	}

	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	scheduleEnabled := false
	if body.ScheduleEnabled != nil {
		scheduleEnabled = *body.ScheduleEnabled
	}

	created, err := s.store.Queries.CreateProjectTarget(ctx, sqlc.CreateProjectTargetParams{
		OrganizationID:      proj.OrganizationID,
		ProjectID:           proj.ID,
		Name:                name,
		Url:                 parsedURL.String(),
		Environment:         env,
		ScanProfile:         profile,
		Enabled:             enabled,
		ScheduleEnabled:     scheduleEnabled,
		OpenapiUrl:          openapiURL,
		AuthConfigEncrypted: authEnc,
		AuthConfigHint:      authHint,
		VerificationToken:   token,
	})
	if err != nil {
		s.logger.Error("create project target", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to create target")
		return
	}

	s.NotifyUpdate(proj.OrganizationID, "project_target_updated", &proj.ID)
	writeJSON(w, http.StatusCreated, map[string]any{"target": toProjectTargetDTO(created)})
}

func (s *Server) handleUpdateProjectTarget(w http.ResponseWriter, r *http.Request) {
	projectID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	}
	targetID, err := uuid.Parse(r.PathValue("targetId"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Target not found")
		return
	}

	var body struct {
		Name            *string                `json:"name"`
		URL             *string                `json:"url"`
		Environment     *string                `json:"environment"`
		ScanProfile     *string                `json:"scanProfile"`
		Enabled         *bool                  `json:"enabled"`
		ScheduleEnabled *bool                  `json:"scheduleEnabled"`
		OpenAPIURL      optionalNullableString `json:"openapiUrl"`
		AuthConfig      *posture.AuthConfig    `json:"authConfig"`
		ClearAuthConfig bool                   `json:"clearAuthConfig"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}

	ctx := r.Context()
	proj, err := s.store.Queries.GetProjectByID(ctx, projectID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	}
	if err != nil {
		s.logger.Error("get project for target update", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update target")
		return
	}

	p, _ := principalFromContext(ctx)
	if !p.CanMaintainProject(proj.OrganizationID, proj.GroupID, proj.ID) {
		writeError(w, http.StatusForbidden, "No permission to manage targets for this project")
		return
	}

	existing, err := s.store.Queries.GetProjectTargetByID(ctx, targetID)
	if errors.Is(err, pgx.ErrNoRows) || existing.ProjectID != projectID {
		writeError(w, http.StatusNotFound, "Target not found")
		return
	}
	if err != nil {
		s.logger.Error("get project target", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update target")
		return
	}

	params := sqlc.UpdateProjectTargetParams{
		ID:                  existing.ID,
		Name:                existing.Name,
		Url:                 existing.Url,
		Environment:         existing.Environment,
		ScanProfile:         existing.ScanProfile,
		Enabled:             existing.Enabled,
		ScheduleEnabled:     existing.ScheduleEnabled,
		OpenapiUrl:          existing.OpenapiUrl,
		AuthConfigEncrypted: existing.AuthConfigEncrypted,
		AuthConfigHint:      existing.AuthConfigHint,
		VerificationToken:   existing.VerificationToken,
		VerificationMethod:  existing.VerificationMethod,
		VerifiedAt:          existing.VerifiedAt,
	}

	if body.Name != nil {
		name := strings.TrimSpace(*body.Name)
		if name == "" {
			writeError(w, http.StatusBadRequest, "Target name must not be empty")
			return
		}
		params.Name = name
	}

	if body.URL != nil {
		newURL, err := posture.ValidateTargetURL(*body.URL)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		oldURL, _ := posture.ValidateTargetURL(existing.Url)
		params.Url = newURL.String()
		// Require re-verification whenever the target host or scheme changes.
		if oldURL == nil || !strings.EqualFold(oldURL.Host, newURL.Host) || oldURL.Scheme != newURL.Scheme {
			tok, err := generateVerificationToken()
			if err != nil {
				writeError(w, http.StatusInternalServerError, "Failed to rotate verification token")
				return
			}
			params.VerificationToken = tok
			params.VerificationMethod = nil
			params.VerifiedAt = nil
		}
	}

	if body.Environment != nil {
		env, ok := parseTargetEnvironment(*body.Environment)
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid environment (expected staging or production)")
			return
		}
		params.Environment = env
	}

	if body.ScanProfile != nil {
		profile, ok := parseTargetScanProfile(*body.ScanProfile)
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid scanProfile (expected http_tls, zap_baseline, or zap_api)")
			return
		}
		params.ScanProfile = profile
	}

	if body.Enabled != nil {
		params.Enabled = *body.Enabled
	}
	if body.ScheduleEnabled != nil {
		params.ScheduleEnabled = *body.ScheduleEnabled
	}

	if body.OpenAPIURL.Set {
		if body.OpenAPIURL.Value == nil || strings.TrimSpace(*body.OpenAPIURL.Value) == "" {
			params.OpenapiUrl = nil
		} else {
			u, err := posture.ValidateTargetURL(*body.OpenAPIURL.Value)
			if err != nil {
				writeError(w, http.StatusBadRequest, "openapiUrl must be a valid http:// or https:// URL")
				return
			}
			s := u.String()
			params.OpenapiUrl = &s
		}
	}

	if body.ClearAuthConfig {
		params.AuthConfigEncrypted = nil
		params.AuthConfigHint = nil
	} else if body.AuthConfig != nil {
		enc, hint, err := s.encryptTargetAuthConfig(body.AuthConfig)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		params.AuthConfigEncrypted = enc
		params.AuthConfigHint = hint
	}

	updated, err := s.store.Queries.UpdateProjectTarget(ctx, params)
	if err != nil {
		s.logger.Error("update project target", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update target")
		return
	}

	s.NotifyUpdate(proj.OrganizationID, "project_target_updated", &proj.ID)
	writeJSON(w, http.StatusOK, map[string]any{"target": toProjectTargetDTO(updated)})
}

func (s *Server) handleDeleteProjectTarget(w http.ResponseWriter, r *http.Request) {
	projectID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	}
	targetID, err := uuid.Parse(r.PathValue("targetId"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Target not found")
		return
	}

	ctx := r.Context()
	proj, err := s.store.Queries.GetProjectByID(ctx, projectID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	}
	if err != nil {
		s.logger.Error("get project for target delete", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to delete target")
		return
	}

	p, _ := principalFromContext(ctx)
	if !p.CanMaintainProject(proj.OrganizationID, proj.GroupID, proj.ID) {
		writeError(w, http.StatusForbidden, "No permission to manage targets for this project")
		return
	}

	existing, err := s.store.Queries.GetProjectTargetByID(ctx, targetID)
	if errors.Is(err, pgx.ErrNoRows) || existing.ProjectID != projectID {
		writeError(w, http.StatusNotFound, "Target not found")
		return
	}
	if err != nil {
		s.logger.Error("get project target for delete", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to delete target")
		return
	}

	if err := s.store.Queries.DeleteProjectTarget(ctx, targetID); err != nil {
		s.logger.Error("delete project target", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to delete target")
		return
	}

	s.NotifyUpdate(proj.OrganizationID, "project_target_updated", &proj.ID)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleVerifyProjectTarget(w http.ResponseWriter, r *http.Request) {
	projectID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	}
	targetID, err := uuid.Parse(r.PathValue("targetId"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Target not found")
		return
	}

	var body struct {
		Method string `json:"method"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}
	method, ok := parseTargetVerificationMethod(body.Method)
	if !ok {
		writeError(w, http.StatusBadRequest, "Invalid verification method (expected dns_txt or well_known)")
		return
	}

	ctx := r.Context()
	proj, err := s.store.Queries.GetProjectByID(ctx, projectID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	}
	if err != nil {
		s.logger.Error("get project for target verify", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to verify target")
		return
	}

	p, _ := principalFromContext(ctx)
	if !p.CanMaintainProject(proj.OrganizationID, proj.GroupID, proj.ID) {
		writeError(w, http.StatusForbidden, "No permission to verify targets for this project")
		return
	}

	target, err := s.store.Queries.GetProjectTargetByID(ctx, targetID)
	if errors.Is(err, pgx.ErrNoRows) || target.ProjectID != projectID {
		writeError(w, http.StatusNotFound, "Target not found")
		return
	}
	if err != nil {
		s.logger.Error("get target for verify", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to verify target")
		return
	}

	updated, err := s.posture.VerifyTarget(ctx, target, method)
	if err != nil {
		if errors.Is(err, posture.ErrVerificationFailed) || errors.Is(err, posture.ErrPrivateTargetBlocked) {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		s.logger.Error("verify project target", "targetId", targetID, "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to verify target")
		return
	}

	s.NotifyUpdate(proj.OrganizationID, "project_target_updated", &proj.ID)
	writeJSON(w, http.StatusOK, map[string]any{"target": toProjectTargetDTO(updated)})
}

func (s *Server) handleScanProjectTarget(w http.ResponseWriter, r *http.Request) {
	projectID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	}
	targetID, err := uuid.Parse(r.PathValue("targetId"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Target not found")
		return
	}

	var body struct {
		Profile *string `json:"profile"`
	}
	if err := decodeJSON(r, &body, true); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}

	ctx := r.Context()
	proj, err := s.store.Queries.GetProjectByID(ctx, projectID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	}
	if err != nil {
		s.logger.Error("get project for target scan", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to scan target")
		return
	}

	p, _ := principalFromContext(ctx)
	if !p.CanMaintainProject(proj.OrganizationID, proj.GroupID, proj.ID) {
		writeError(w, http.StatusForbidden, "No permission to run security scans in this project")
		return
	}

	target, err := s.store.Queries.GetProjectTargetByID(ctx, targetID)
	if errors.Is(err, pgx.ErrNoRows) || target.ProjectID != projectID {
		writeError(w, http.StatusNotFound, "Target not found")
		return
	}
	if err != nil {
		s.logger.Error("get target for scan", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to scan target")
		return
	}
	if !target.Enabled {
		writeError(w, http.StatusConflict, "Target is disabled; enable it before scanning")
		return
	}

	profile := target.ScanProfile
	if body.Profile != nil && strings.TrimSpace(*body.Profile) != "" {
		parsed, ok := parseTargetScanProfile(*body.Profile)
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid profile (expected http_tls, zap_baseline, or zap_api)")
			return
		}
		profile = parsed
	}

	actorID := p.User.ID
	if profile != sqlc.TargetScanProfileHttpTls {
		queued, err := s.secscan.QueueZAPScan(ctx, target, profile, &actorID)
		if err != nil {
			switch {
			case errors.Is(err, secscan.ErrTargetUnverified), errors.Is(err, secscan.ErrProductionDisallowed):
				writeError(w, http.StatusUnprocessableEntity, err.Error())
			case errors.Is(err, secscan.ErrMissingOpenAPIURL):
				writeError(w, http.StatusBadRequest, err.Error())
			case errors.Is(err, secscan.ErrScanConflict):
				writeError(w, http.StatusConflict, err.Error())
			default:
				s.logger.Error("queue ZAP scan", "targetId", targetID, "error", err)
				writeError(w, http.StatusInternalServerError, "Failed to queue security scan")
			}
			return
		}
		s.NotifyUpdate(proj.OrganizationID, "security_scan_updated", &proj.ID)
		writeJSON(w, http.StatusAccepted, map[string]any{
			"scan": securityScanRunDTO{
				ID:                queued.ID,
				OrganizationID:    queued.OrganizationID,
				ProjectID:         queued.ProjectID,
				ProjectName:       proj.Name,
				TargetID:          queued.TargetID,
				TargetName:        &target.Name,
				TargetURL:         &target.Url,
				TriggeredByUserID: queued.TriggeredByUserID,
				Source:            queued.Source,
				ToolName:          queued.ToolName,
				ToolVersion:       queued.ToolVersion,
				Status:            queued.Status,
				Summary:           queued.Summary,
				CreatedAt:         queued.CreatedAt,
				UpdatedAt:         queued.UpdatedAt,
			},
		})
		return
	}

	result, err := s.posture.ScanTarget(ctx, target, &actorID)
	if err != nil {
		if errors.Is(err, posture.ErrPrivateTargetBlocked) {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		s.logger.Warn("passive HTTP/TLS scan failed", "targetId", targetID, "error", err)
		writeError(w, http.StatusBadGateway, "Passive HTTP/TLS scan failed: "+err.Error())
		return
	}

	s.NotifyUpdate(proj.OrganizationID, "security_scan_completed", &proj.ID)
	writeJSON(w, http.StatusCreated, map[string]any{"scan": result})
}
