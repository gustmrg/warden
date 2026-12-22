package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"warden/api/internal/store/sqlc"
)

type alertChannelDTO struct {
	ID         uuid.UUID        `json:"id"`
	Type       sqlc.ChannelType `json:"type"`
	Name       string           `json:"name"`
	TargetHint string           `json:"targetHint"`
	CreatedAt  time.Time        `json:"createdAt"`
}

type alertRuleDTO struct {
	ID               uuid.UUID     `json:"id"`
	OrganizationID   uuid.UUID     `json:"organizationId"`
	ProjectID        *uuid.UUID    `json:"projectId"`
	ChannelID        uuid.UUID     `json:"channelId"`
	MinSeverity      sqlc.Severity `json:"minSeverity"`
	IncludeKev       bool          `json:"includeKev"`
	IncludeDev       bool          `json:"includeDev"`
	NotifyOnboarding bool          `json:"notifyOnboarding"`
	CreatedAt        time.Time     `json:"createdAt"`
}

func toAlertRuleDTO(r sqlc.AlertRule) alertRuleDTO {
	return alertRuleDTO{
		ID:               r.ID,
		OrganizationID:   r.OrganizationID,
		ProjectID:        r.ProjectID,
		ChannelID:        r.ChannelID,
		MinSeverity:      r.MinSeverity,
		IncludeKev:       r.IncludeKev,
		IncludeDev:       r.IncludeDev,
		NotifyOnboarding: r.NotifyOnboarding,
		CreatedAt:        r.CreatedAt,
	}
}

func (s *Server) handleListAlertChannels(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if p, ok := principalFromContext(ctx); ok && !p.IsMaintainerSomewhere() {
		writeError(w, http.StatusForbidden, "No permission to list alert channels")
		return
	}
	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list channels")
		return
	}

	rows, err := s.store.Queries.ListAlertChannelsByOrg(ctx, orgID)
	if err != nil {
		s.logger.Error("list alert channels", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list channels")
		return
	}

	channels := make([]alertChannelDTO, 0, len(rows))
	for _, c := range rows {
		channels = append(channels, alertChannelDTO{
			ID:         c.ID,
			Type:       c.Type,
			Name:       c.Name,
			TargetHint: c.TargetHint,
			CreatedAt:  c.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"channels": channels})
}

func (s *Server) handleCreateAlertChannel(w http.ResponseWriter, r *http.Request) {
	if p, ok := principalFromContext(r.Context()); ok && !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Only admins can manage alert channels")
		return
	}
	var body struct {
		Type       string `json:"type"`
		Name       string `json:"name"`
		WebhookURL string `json:"webhookUrl"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}

	name := strings.TrimSpace(body.Name)
	webhookURL := strings.TrimSpace(body.WebhookURL)
	chType := sqlc.ChannelType(body.Type)
	provider, ok := s.alerts.Provider(chType)
	if !ok || len(name) < 1 || len(name) > 80 || webhookURL == "" {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}

	if !s.secrets.Configured() {
		writeError(w, http.StatusServiceUnavailable, "ENCRYPTION_KEY is not configured on the server")
		return
	}

	target, valid := provider.ParseTarget(webhookURL)
	if !valid {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("Invalid webhook URL for %s", chType))
		return
	}

	ctx := r.Context()
	if err := provider.VerifyTarget(ctx, target.URL); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	encrypted, err := s.secrets.Encrypt(target.URL)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to encrypt webhook")
		return
	}

	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to create channel")
		return
	}

	created, err := s.store.Queries.CreateAlertChannel(ctx, sqlc.CreateAlertChannelParams{
		OrganizationID:      orgID,
		Type:                chType,
		Name:                name,
		WebhookUrlEncrypted: encrypted,
		TargetHint:          target.Hint,
	})
	if err != nil {
		s.logger.Error("create alert channel", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to create channel")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"channel": alertChannelDTO{
			ID:         created.ID,
			Type:       created.Type,
			Name:       created.Name,
			TargetHint: created.TargetHint,
			CreatedAt:  created.CreatedAt,
		},
	})
}

func (s *Server) handleUpdateAlertChannel(w http.ResponseWriter, r *http.Request) {
	if p, ok := principalFromContext(r.Context()); ok && !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Only admins can manage alert channels")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Channel not found")
		return
	}
	var body struct {
		Name       *string `json:"name"`
		WebhookURL *string `json:"webhookUrl"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}

	ctx := r.Context()
	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update channel")
		return
	}
	ch, err := s.store.Queries.GetAlertChannelByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && ch.OrganizationID != orgID) {
		writeError(w, http.StatusNotFound, "Channel not found")
		return
	}
	if err != nil {
		s.logger.Error("get channel", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update channel")
		return
	}

	params := sqlc.UpdateAlertChannelParams{
		ID:                  ch.ID,
		OrganizationID:      ch.OrganizationID,
		Name:                ch.Name,
		WebhookUrlEncrypted: ch.WebhookUrlEncrypted,
		TargetHint:          ch.TargetHint,
	}
	if body.Name != nil {
		name := strings.TrimSpace(*body.Name)
		if len(name) < 1 || len(name) > 80 {
			writeError(w, http.StatusBadRequest, "Invalid payload")
			return
		}
		params.Name = name
	}

	if body.WebhookURL != nil {
		webhookURL := strings.TrimSpace(*body.WebhookURL)
		provider, ok := s.alerts.Provider(ch.Type)
		if !ok || webhookURL == "" {
			writeError(w, http.StatusBadRequest, "Invalid payload")
			return
		}
		if !s.secrets.Configured() {
			writeError(w, http.StatusServiceUnavailable, "ENCRYPTION_KEY is not configured on the server")
			return
		}
		target, valid := provider.ParseTarget(webhookURL)
		if !valid {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("Invalid webhook URL for %s", ch.Type))
			return
		}
		if err := provider.VerifyTarget(ctx, target.URL); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		encrypted, err := s.secrets.Encrypt(target.URL)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "Failed to encrypt webhook")
			return
		}
		params.WebhookUrlEncrypted = encrypted
		params.TargetHint = target.Hint
	}

	updated, err := s.store.Queries.UpdateAlertChannel(ctx, params)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Channel not found")
		return
	}
	if err != nil {
		s.logger.Error("update alert channel", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update channel")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"channel": alertChannelDTO{
			ID:         updated.ID,
			Type:       updated.Type,
			Name:       updated.Name,
			TargetHint: updated.TargetHint,
			CreatedAt:  updated.CreatedAt,
		},
	})
}

func (s *Server) handleTestAlertChannel(w http.ResponseWriter, r *http.Request) {
	if p, ok := principalFromContext(r.Context()); ok && !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Only admins can test alert channels")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Channel not found")
		return
	}
	ctx := r.Context()
	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to load channel")
		return
	}

	ch, err := s.store.Queries.GetAlertChannelByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && ch.OrganizationID != orgID) {
		writeError(w, http.StatusNotFound, "Channel not found")
		return
	}
	if err != nil {
		s.logger.Error("get channel", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to load channel")
		return
	}

	if err := s.alerts.SendTestMessage(ctx, ch); err != nil {
		s.logger.Warn("channel test delivery failed", "channelId", id, "error", err)
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sent": true})
}

func (s *Server) handleDeleteAlertChannel(w http.ResponseWriter, r *http.Request) {
	if p, ok := principalFromContext(r.Context()); ok && !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Only admins can delete alert channels")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Channel not found")
		return
	}
	ctx := r.Context()
	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to delete channel")
		return
	}
	ch, err := s.store.Queries.GetAlertChannelByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && ch.OrganizationID != orgID) {
		writeError(w, http.StatusNotFound, "Channel not found")
		return
	}
	if err != nil {
		s.logger.Error("get channel", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to delete channel")
		return
	}

	inUse, err := s.store.Queries.HasAlertRuleForChannel(ctx, id)
	if err != nil {
		s.logger.Error("check channel usage", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to delete channel")
		return
	}
	if inUse {
		writeError(w, http.StatusConflict, "Channel is used by alert rules; remove those rules first.")
		return
	}

	deletedID, err := s.store.Queries.DeleteAlertChannel(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Channel not found")
		return
	}
	if err != nil {
		s.logger.Error("delete channel", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to delete channel")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": deletedID})
}

func (s *Server) handleListAlertRules(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if p, ok := principalFromContext(ctx); ok && !p.IsMaintainerSomewhere() {
		writeError(w, http.StatusForbidden, "No permission to list alert rules")
		return
	}
	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list rules")
		return
	}

	rows, err := s.store.Queries.ListAlertRulesByOrg(ctx, orgID)
	if err != nil {
		s.logger.Error("list alert rules", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list rules")
		return
	}

	rules := make([]alertRuleDTO, 0, len(rows))
	for _, row := range rows {
		rules = append(rules, toAlertRuleDTO(row))
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) handleCreateAlertRule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ProjectID        *string `json:"projectId"`
		ChannelID        string  `json:"channelId"`
		MinSeverity      *string `json:"minSeverity"`
		IncludeKev       *bool   `json:"includeKev"`
		IncludeDev       *bool   `json:"includeDev"`
		NotifyOnboarding *bool   `json:"notifyOnboarding"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}

	channelID, err := uuid.Parse(body.ChannelID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}

	var projectID *uuid.UUID
	if body.ProjectID != nil && *body.ProjectID != "" {
		pid, err := uuid.Parse(*body.ProjectID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "Invalid payload")
			return
		}
		projectID = &pid
	}

	minSev := sqlc.SeverityCritical
	if body.MinSeverity != nil {
		sev, ok := parseAlertMinSeverity(*body.MinSeverity)
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid payload")
			return
		}
		minSev = sev
	}

	includeKev := true
	if body.IncludeKev != nil {
		includeKev = *body.IncludeKev
	}
	includeDev := false
	if body.IncludeDev != nil {
		includeDev = *body.IncludeDev
	}
	notifyOnboarding := true
	if body.NotifyOnboarding != nil {
		notifyOnboarding = *body.NotifyOnboarding
	}

	ctx := r.Context()
	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to create rule")
		return
	}

	if !s.checkAlertRuleChannel(w, r, orgID, channelID, "Failed to create rule") {
		return
	}
	if !s.authorizeAlertRuleScope(w, r, orgID, projectID, "create", "Failed to create rule") {
		return
	}

	created, err := s.store.Queries.CreateAlertRule(ctx, sqlc.CreateAlertRuleParams{
		OrganizationID:   orgID,
		ProjectID:        projectID,
		ChannelID:        channelID,
		MinSeverity:      minSev,
		IncludeKev:       includeKev,
		IncludeDev:       includeDev,
		NotifyOnboarding: notifyOnboarding,
	})
	if err != nil {
		s.logger.Error("create alert rule", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to create rule")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{"rule": toAlertRuleDTO(created)})
}

func parseAlertMinSeverity(raw string) (sqlc.Severity, bool) {
	switch sev := sqlc.Severity(raw); sev {
	case sqlc.SeverityCritical, sqlc.SeverityHigh, sqlc.SeverityMedium, sqlc.SeverityLow:
		return sev, true
	}
	return "", false
}

// checkAlertRuleChannel writes the error response and returns false when the
// channel does not belong to the organization.
func (s *Server) checkAlertRuleChannel(w http.ResponseWriter, r *http.Request, orgID, channelID uuid.UUID, failMsg string) bool {
	_, err := s.store.Queries.GetAlertChannelByIDAndOrg(r.Context(), sqlc.GetAlertChannelByIDAndOrgParams{
		ID:             channelID,
		OrganizationID: orgID,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusBadRequest, "Channel not found")
		return false
	}
	if err != nil {
		s.logger.Error("get channel", "error", err)
		writeError(w, http.StatusInternalServerError, failMsg)
		return false
	}
	return true
}

// authorizeAlertRuleScope enforces who may manage a rule: admins for
// organization defaults (projectID nil), project maintainers for project rules.
func (s *Server) authorizeAlertRuleScope(w http.ResponseWriter, r *http.Request, orgID uuid.UUID, projectID *uuid.UUID, verb, failMsg string) bool {
	ctx := r.Context()
	p, hasPrincipal := principalFromContext(ctx)
	if projectID == nil {
		if hasPrincipal && !p.IsAdmin() {
			writeError(w, http.StatusForbidden, fmt.Sprintf("Only admins can %s organization default rules", verb))
			return false
		}
		return true
	}
	proj, err := s.store.Queries.GetProjectByID(ctx, *projectID)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && proj.OrganizationID != orgID) {
		writeError(w, http.StatusBadRequest, "Project not found")
		return false
	}
	if err != nil {
		s.logger.Error("get project", "error", err)
		writeError(w, http.StatusInternalServerError, failMsg)
		return false
	}
	if hasPrincipal && !p.CanMaintainProject(proj.OrganizationID, proj.GroupID, proj.ID) {
		writeError(w, http.StatusForbidden, fmt.Sprintf("No permission to %s rules in this project", verb))
		return false
	}
	return true
}

func (s *Server) handleUpdateAlertRule(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Rule not found")
		return
	}
	// The rule's scope (projectId) is immutable, so the payload does not accept it.
	var body struct {
		ChannelID        *string `json:"channelId"`
		MinSeverity      *string `json:"minSeverity"`
		IncludeKev       *bool   `json:"includeKev"`
		IncludeDev       *bool   `json:"includeDev"`
		NotifyOnboarding *bool   `json:"notifyOnboarding"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}

	ctx := r.Context()
	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update rule")
		return
	}

	rule, err := s.store.Queries.GetAlertRuleByIDAndOrg(ctx, sqlc.GetAlertRuleByIDAndOrgParams{
		ID:             id,
		OrganizationID: orgID,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Rule not found")
		return
	}
	if err != nil {
		s.logger.Error("get alert rule", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update rule")
		return
	}
	if !s.authorizeAlertRuleScope(w, r, orgID, rule.ProjectID, "edit", "Failed to update rule") {
		return
	}

	params := sqlc.UpdateAlertRuleParams{
		ID:               rule.ID,
		OrganizationID:   rule.OrganizationID,
		ChannelID:        rule.ChannelID,
		MinSeverity:      rule.MinSeverity,
		IncludeKev:       rule.IncludeKev,
		IncludeDev:       rule.IncludeDev,
		NotifyOnboarding: rule.NotifyOnboarding,
	}
	if body.ChannelID != nil {
		channelID, err := uuid.Parse(*body.ChannelID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "Invalid payload")
			return
		}
		if !s.checkAlertRuleChannel(w, r, orgID, channelID, "Failed to update rule") {
			return
		}
		params.ChannelID = channelID
	}
	if body.MinSeverity != nil {
		sev, ok := parseAlertMinSeverity(*body.MinSeverity)
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid payload")
			return
		}
		params.MinSeverity = sev
	}
	if body.IncludeKev != nil {
		params.IncludeKev = *body.IncludeKev
	}
	if body.IncludeDev != nil {
		params.IncludeDev = *body.IncludeDev
	}
	if body.NotifyOnboarding != nil {
		params.NotifyOnboarding = *body.NotifyOnboarding
	}

	updated, err := s.store.Queries.UpdateAlertRule(ctx, params)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Rule not found")
		return
	}
	if err != nil {
		s.logger.Error("update alert rule", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update rule")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rule": toAlertRuleDTO(updated)})
}

func (s *Server) handleDeleteAlertRule(w http.ResponseWriter, r *http.Request) {
	if p, ok := principalFromContext(r.Context()); ok && !p.IsMaintainerSomewhere() {
		writeError(w, http.StatusForbidden, "No permission to delete alert rules")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Rule not found")
		return
	}

	ctx := r.Context()
	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to delete rule")
		return
	}
	rule, err := s.store.Queries.GetAlertRuleByIDAndOrg(ctx, sqlc.GetAlertRuleByIDAndOrgParams{
		ID:             id,
		OrganizationID: orgID,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Rule not found")
		return
	}
	if err != nil {
		s.logger.Error("get alert rule", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to delete rule")
		return
	}
	if !s.authorizeAlertRuleScope(w, r, orgID, rule.ProjectID, "delete", "Failed to delete rule") {
		return
	}

	deletedID, err := s.store.Queries.DeleteAlertRule(ctx, rule.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Rule not found")
		return
	}
	if err != nil {
		s.logger.Error("delete rule", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to delete rule")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": deletedID})
}
