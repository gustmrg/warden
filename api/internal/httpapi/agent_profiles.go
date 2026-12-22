package httpapi

import (
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"warden/api/internal/store/sqlc"
)

const (
	defaultAgentTimeoutSeconds = 900
	minAgentTimeoutSeconds     = 60
	maxAgentTimeoutSeconds     = 86400
	maxAgentExtraArgs          = 20
)

type agentProfileDTO struct {
	ID             uuid.UUID        `json:"id"`
	Name           string           `json:"name"`
	Preset         sqlc.AgentPreset `json:"preset"`
	Binary         string           `json:"binary"`
	Model          *string          `json:"model"`
	ExtraArgs      []string         `json:"extraArgs"`
	TimeoutSeconds int32            `json:"timeoutSeconds"`
	IsDefault      bool             `json:"isDefault"`
	Enabled        bool             `json:"enabled"`
	ProjectCount   int64            `json:"projectCount"`
	CreatedAt      time.Time        `json:"createdAt"`
	UpdatedAt      time.Time        `json:"updatedAt"`
}

func parseAgentPreset(raw string) (sqlc.AgentPreset, bool) {
	switch strings.TrimSpace(raw) {
	case string(sqlc.AgentPresetClaude):
		return sqlc.AgentPresetClaude, true
	case string(sqlc.AgentPresetCodex):
		return sqlc.AgentPresetCodex, true
	case string(sqlc.AgentPresetOpencode):
		return sqlc.AgentPresetOpencode, true
	case string(sqlc.AgentPresetGemini):
		return sqlc.AgentPresetGemini, true
	case string(sqlc.AgentPresetPi):
		return sqlc.AgentPresetPi, true
	case string(sqlc.AgentPresetCustom):
		return sqlc.AgentPresetCustom, true
	default:
		return "", false
	}
}

func defaultBinaryForPreset(preset sqlc.AgentPreset) string {
	switch preset {
	case sqlc.AgentPresetClaude:
		return "claude"
	case sqlc.AgentPresetCodex:
		return "codex"
	case sqlc.AgentPresetOpencode:
		return "opencode"
	case sqlc.AgentPresetGemini:
		return "gemini"
	case sqlc.AgentPresetPi:
		return "pi"
	default:
		return ""
	}
}

func validateCLIBinary(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < 1 || len(trimmed) > 120 {
		return "", false
	}
	if strings.ContainsAny(trimmed, " \t\r\n;|&`$()<>*?'\"") {
		return "", false
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	return trimmed, true
}

func validateModelName(raw *string) (*string, bool) {
	if raw == nil {
		return nil, true
	}
	trimmed := strings.TrimSpace(*raw)
	if trimmed == "" {
		return nil, true
	}
	if len(trimmed) > 120 || strings.ContainsAny(trimmed, " \t\r\n") {
		return nil, false
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return nil, false
		}
	}
	return &trimmed, true
}

func validateExtraArgs(args []string) ([]string, bool) {
	if len(args) > maxAgentExtraArgs {
		return nil, false
	}
	cleaned := make([]string, 0, len(args))
	for _, arg := range args {
		trimmed := strings.TrimSpace(arg)
		if trimmed == "" {
			continue
		}
		if len(trimmed) > 200 || strings.ContainsAny(trimmed, "\r\n\x00") {
			return nil, false
		}
		cleaned = append(cleaned, trimmed)
	}
	return cleaned, true
}

func validateTimeoutSeconds(sec int32) bool {
	return sec >= minAgentTimeoutSeconds && sec <= maxAgentTimeoutSeconds
}

func toAgentProfileDTO(ap sqlc.AgentProfile, projectCount int64) agentProfileDTO {
	extraArgs := ap.ExtraArgs
	if extraArgs == nil {
		extraArgs = []string{}
	}
	return agentProfileDTO{
		ID:             ap.ID,
		Name:           ap.Name,
		Preset:         ap.Preset,
		Binary:         ap.CliBinary,
		Model:          ap.Model,
		ExtraArgs:      extraArgs,
		TimeoutSeconds: ap.TimeoutSeconds,
		IsDefault:      ap.IsDefault,
		Enabled:        ap.Enabled,
		ProjectCount:   projectCount,
		CreatedAt:      ap.CreatedAt,
		UpdatedAt:      ap.UpdatedAt,
	}
}

func (s *Server) handleListAgentProfiles(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if p, ok := principalFromContext(ctx); ok && !p.IsMaintainerSomewhere() {
		writeError(w, http.StatusForbidden, "No permission to list coding agent profiles")
		return
	}
	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list coding agent profiles")
		return
	}

	rows, err := s.store.Queries.ListAgentProfilesByOrg(ctx, orgID)
	if err != nil {
		s.logger.Error("list agent profiles", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list coding agent profiles")
		return
	}

	profiles := make([]agentProfileDTO, 0, len(rows))
	for _, row := range rows {
		extraArgs := row.ExtraArgs
		if extraArgs == nil {
			extraArgs = []string{}
		}
		profiles = append(profiles, agentProfileDTO{
			ID:             row.ID,
			Name:           row.Name,
			Preset:         row.Preset,
			Binary:         row.CliBinary,
			Model:          row.Model,
			ExtraArgs:      extraArgs,
			TimeoutSeconds: row.TimeoutSeconds,
			IsDefault:      row.IsDefault,
			Enabled:        row.Enabled,
			ProjectCount:   row.ProjectCount,
			CreatedAt:      row.CreatedAt,
			UpdatedAt:      row.UpdatedAt,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{"profiles": profiles})
}

func (s *Server) handleCreateAgentProfile(w http.ResponseWriter, r *http.Request) {
	if p, ok := principalFromContext(r.Context()); ok && !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Only administrators can manage coding agent profiles")
		return
	}
	var body struct {
		Name           string   `json:"name"`
		Preset         string   `json:"preset"`
		Binary         string   `json:"binary"`
		Model          *string  `json:"model"`
		ExtraArgs      []string `json:"extraArgs"`
		TimeoutSeconds *int32   `json:"timeoutSeconds"`
		IsDefault      bool     `json:"isDefault"`
		Enabled        *bool    `json:"enabled"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}

	name := strings.TrimSpace(body.Name)
	if len(name) < 1 || len(name) > 80 {
		writeError(w, http.StatusBadRequest, "Name must be between 1 and 80 characters")
		return
	}
	preset, ok := parseAgentPreset(body.Preset)
	if !ok {
		writeError(w, http.StatusBadRequest, "Invalid preset; use claude, codex, opencode, gemini, pi, or custom")
		return
	}

	binaryInput := strings.TrimSpace(body.Binary)
	if binaryInput == "" {
		binaryInput = defaultBinaryForPreset(preset)
	}
	cliBinary, ok := validateCLIBinary(binaryInput)
	if !ok {
		writeError(w, http.StatusBadRequest, "Invalid CLI binary name or path")
		return
	}

	model, ok := validateModelName(body.Model)
	if !ok {
		writeError(w, http.StatusBadRequest, "Invalid model name")
		return
	}

	extraArgs, ok := validateExtraArgs(body.ExtraArgs)
	if !ok {
		writeError(w, http.StatusBadRequest, "Invalid extra arguments")
		return
	}

	timeout := int32(defaultAgentTimeoutSeconds)
	if body.TimeoutSeconds != nil {
		if !validateTimeoutSeconds(*body.TimeoutSeconds) {
			writeError(w, http.StatusBadRequest, "Timeout must be between 1 minute and 24 hours")
			return
		}
		timeout = *body.TimeoutSeconds
	}

	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	if body.IsDefault && !enabled {
		writeError(w, http.StatusBadRequest, "A disabled agent profile cannot be set as organization default")
		return
	}

	ctx := r.Context()
	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to create coding agent profile")
		return
	}

	var created sqlc.AgentProfile
	err = s.store.WithTx(ctx, func(q *sqlc.Queries) error {
		if body.IsDefault {
			if err := q.ClearDefaultAgentProfileByOrg(ctx, orgID); err != nil {
				return err
			}
		}
		var err error
		created, err = q.CreateAgentProfile(ctx, sqlc.CreateAgentProfileParams{
			OrganizationID: orgID,
			Name:           name,
			Preset:         preset,
			CliBinary:      cliBinary,
			Model:          model,
			ExtraArgs:      extraArgs,
			TimeoutSeconds: timeout,
			IsDefault:      body.IsDefault,
			Enabled:        enabled,
		})
		return err
	})
	if err != nil {
		s.logger.Error("create agent profile", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to create coding agent profile")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"profile": toAgentProfileDTO(created, 0),
	})
}

func (s *Server) handleUpdateAgentProfile(w http.ResponseWriter, r *http.Request) {
	if p, ok := principalFromContext(r.Context()); ok && !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Only administrators can manage coding agent profiles")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Agent profile not found")
		return
	}

	var body struct {
		Name           *string                `json:"name"`
		Preset         *string                `json:"preset"`
		Binary         *string                `json:"binary"`
		Model          optionalNullableString `json:"model"`
		ExtraArgs      *[]string              `json:"extraArgs"`
		TimeoutSeconds *int32                 `json:"timeoutSeconds"`
		IsDefault      *bool                  `json:"isDefault"`
		Enabled        *bool                  `json:"enabled"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}

	ctx := r.Context()
	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update coding agent profile")
		return
	}
	current, err := s.store.Queries.GetAgentProfileByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && current.OrganizationID != orgID) {
		writeError(w, http.StatusNotFound, "Agent profile not found")
		return
	}
	if err != nil {
		s.logger.Error("get agent profile", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update coding agent profile")
		return
	}

	name := current.Name
	if body.Name != nil {
		trimmed := strings.TrimSpace(*body.Name)
		if len(trimmed) < 1 || len(trimmed) > 80 {
			writeError(w, http.StatusBadRequest, "Name must be between 1 and 80 characters")
			return
		}
		name = trimmed
	}

	preset := current.Preset
	if body.Preset != nil {
		parsed, ok := parseAgentPreset(*body.Preset)
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid preset; use claude, codex, opencode, gemini, pi, or custom")
			return
		}
		preset = parsed
	}

	cliBinary := current.CliBinary
	if body.Binary != nil {
		trimmed := strings.TrimSpace(*body.Binary)
		if trimmed == "" {
			trimmed = defaultBinaryForPreset(preset)
		}
		valid, ok := validateCLIBinary(trimmed)
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid CLI binary name or path")
			return
		}
		cliBinary = valid
	}

	model := current.Model
	if body.Model.Set {
		valid, ok := validateModelName(body.Model.Value)
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid model name")
			return
		}
		model = valid
	}

	extraArgs := current.ExtraArgs
	if body.ExtraArgs != nil {
		valid, ok := validateExtraArgs(*body.ExtraArgs)
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid extra arguments")
			return
		}
		extraArgs = valid
	}
	if extraArgs == nil {
		extraArgs = []string{}
	}

	timeout := current.TimeoutSeconds
	if body.TimeoutSeconds != nil {
		if !validateTimeoutSeconds(*body.TimeoutSeconds) {
			writeError(w, http.StatusBadRequest, "Timeout must be between 1 minute and 24 hours")
			return
		}
		timeout = *body.TimeoutSeconds
	}

	enabled := current.Enabled
	if body.Enabled != nil {
		enabled = *body.Enabled
	}

	isDefault := current.IsDefault
	if body.IsDefault != nil {
		isDefault = *body.IsDefault
	}
	if isDefault && !enabled {
		writeError(w, http.StatusBadRequest, "A disabled agent profile cannot be set as organization default")
		return
	}

	var updated sqlc.AgentProfile
	err = s.store.WithTx(ctx, func(q *sqlc.Queries) error {
		if isDefault && !current.IsDefault {
			if err := q.ClearDefaultAgentProfileByOrg(ctx, current.OrganizationID); err != nil {
				return err
			}
		}
		var err error
		updated, err = q.UpdateAgentProfile(ctx, sqlc.UpdateAgentProfileParams{
			ID:             id,
			Name:           name,
			Preset:         preset,
			CliBinary:      cliBinary,
			Model:          model,
			ExtraArgs:      extraArgs,
			TimeoutSeconds: timeout,
			IsDefault:      isDefault,
			Enabled:        enabled,
		})
		return err
	})
	if err != nil {
		s.logger.Error("update agent profile", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update coding agent profile")
		return
	}

	count, err := s.store.Queries.CountProjectsUsingAgentProfile(ctx, &id)
	if err != nil {
		s.logger.Error("count projects using agent profile", "error", err)
		count = 0
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"profile": toAgentProfileDTO(updated, count),
	})
}

func (s *Server) handleDeleteAgentProfile(w http.ResponseWriter, r *http.Request) {
	if p, ok := principalFromContext(r.Context()); ok && !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Only administrators can delete coding agent profiles")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Agent profile not found")
		return
	}

	ctx := r.Context()
	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to delete coding agent profile")
		return
	}
	current, err := s.store.Queries.GetAgentProfileByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && current.OrganizationID != orgID) {
		writeError(w, http.StatusNotFound, "Agent profile not found")
		return
	}
	if err != nil {
		s.logger.Error("get agent profile", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to delete coding agent profile")
		return
	}

	deletedID, err := s.store.Queries.DeleteAgentProfile(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Agent profile not found")
		return
	}
	if err != nil {
		s.logger.Error("delete agent profile", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to delete coding agent profile")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": deletedID})
}
