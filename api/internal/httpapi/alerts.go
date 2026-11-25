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
		writeError(w, http.StatusForbidden, "Sem permissão para listar canais de alerta")
		return
	}
	tenant, err := s.store.EnsureDefaultTenant(ctx)
	if err != nil {
		s.logger.Error("garantir tenant padrão", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao listar canais")
		return
	}

	rows, err := s.store.Queries.ListAlertChannelsByOrg(ctx, tenant.Organization.ID)
	if err != nil {
		s.logger.Error("listar canais de alerta", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao listar canais")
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
		writeError(w, http.StatusForbidden, "Apenas administradores podem gerenciar canais de alerta")
		return
	}
	var body struct {
		Type       string `json:"type"`
		Name       string `json:"name"`
		WebhookURL string `json:"webhookUrl"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Payload inválido")
		return
	}

	name := strings.TrimSpace(body.Name)
	webhookURL := strings.TrimSpace(body.WebhookURL)
	chType := sqlc.ChannelType(body.Type)
	provider, ok := s.alerts.Provider(chType)
	if !ok || len(name) < 1 || len(name) > 80 || webhookURL == "" {
		writeError(w, http.StatusBadRequest, "Payload inválido")
		return
	}

	if !s.secrets.Configured() {
		writeError(w, http.StatusServiceUnavailable, "ENCRYPTION_KEY não configurada no servidor")
		return
	}

	target, valid := provider.ParseTarget(webhookURL)
	if !valid {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("URL de webhook inválida para %s", chType))
		return
	}

	ctx := r.Context()
	if err := provider.VerifyTarget(ctx, target.URL); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	encrypted, err := s.secrets.Encrypt(target.URL)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Falha ao criptografar webhook")
		return
	}

	tenant, err := s.store.EnsureDefaultTenant(ctx)
	if err != nil {
		s.logger.Error("garantir tenant padrão", "error", err)
		writeError(w, http.StatusInternalServerError, "Falha ao criar canal")
		return
	}

	created, err := s.store.Queries.CreateAlertChannel(ctx, sqlc.CreateAlertChannelParams{
		OrganizationID:      tenant.Organization.ID,
		Type:                chType,
		Name:                name,
		WebhookUrlEncrypted: encrypted,
		TargetHint:          target.Hint,
	})
	if err != nil {
		s.logger.Error("criar canal de alerta", "error", err)
		writeError(w, http.StatusInternalServerError, "Falha ao criar canal")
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

func (s *Server) handleTestAlertChannel(w http.ResponseWriter, r *http.Request) {
	if p, ok := principalFromContext(r.Context()); ok && !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Apenas administradores podem testar canais de alerta")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Canal não encontrado")
		return
	}
	ctx := r.Context()

	ch, err := s.store.Queries.GetAlertChannelByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Canal não encontrado")
		return
	}
	if err != nil {
		s.logger.Error("buscar canal", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao buscar canal")
		return
	}

	if err := s.alerts.SendTestMessage(ctx, ch); err != nil {
		s.logger.Warn("falha no envio de teste do canal", "channelId", id, "error", err)
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sent": true})
}

func (s *Server) handleDeleteAlertChannel(w http.ResponseWriter, r *http.Request) {
	if p, ok := principalFromContext(r.Context()); ok && !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Apenas administradores podem excluir canais de alerta")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Canal não encontrado")
		return
	}
	ctx := r.Context()

	inUse, err := s.store.Queries.HasAlertRuleForChannel(ctx, id)
	if err != nil {
		s.logger.Error("verificar uso do canal", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao excluir canal")
		return
	}
	if inUse {
		writeError(w, http.StatusConflict, "Canal usado por regras de alerta; remova as regras antes.")
		return
	}

	deletedID, err := s.store.Queries.DeleteAlertChannel(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Canal não encontrado")
		return
	}
	if err != nil {
		s.logger.Error("excluir canal", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao excluir canal")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": deletedID})
}

func (s *Server) handleListAlertRules(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if p, ok := principalFromContext(ctx); ok && !p.IsMaintainerSomewhere() {
		writeError(w, http.StatusForbidden, "Sem permissão para listar regras de alerta")
		return
	}
	tenant, err := s.store.EnsureDefaultTenant(ctx)
	if err != nil {
		s.logger.Error("garantir tenant padrão", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao listar regras")
		return
	}

	rows, err := s.store.Queries.ListAlertRulesByOrg(ctx, tenant.Organization.ID)
	if err != nil {
		s.logger.Error("listar regras de alerta", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao listar regras")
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
		writeError(w, http.StatusBadRequest, "Payload inválido")
		return
	}

	channelID, err := uuid.Parse(body.ChannelID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Payload inválido")
		return
	}

	var projectID *uuid.UUID
	if body.ProjectID != nil && *body.ProjectID != "" {
		pid, err := uuid.Parse(*body.ProjectID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "Payload inválido")
			return
		}
		projectID = &pid
	}

	minSev := sqlc.SeverityCritical
	if body.MinSeverity != nil {
		switch sqlc.Severity(*body.MinSeverity) {
		case sqlc.SeverityCritical, sqlc.SeverityHigh, sqlc.SeverityMedium, sqlc.SeverityLow:
			minSev = sqlc.Severity(*body.MinSeverity)
		default:
			writeError(w, http.StatusBadRequest, "Payload inválido")
			return
		}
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
	tenant, err := s.store.EnsureDefaultTenant(ctx)
	if err != nil {
		s.logger.Error("garantir tenant padrão", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao criar regra")
		return
	}

	if _, err := s.store.Queries.GetAlertChannelByIDAndOrg(ctx, sqlc.GetAlertChannelByIDAndOrgParams{
		ID:             channelID,
		OrganizationID: tenant.Organization.ID,
	}); errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusBadRequest, "Canal não encontrado")
		return
	} else if err != nil {
		s.logger.Error("buscar canal", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao criar regra")
		return
	}

	if projectID != nil {
		proj, err := s.store.Queries.GetProjectByID(ctx, *projectID)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && proj.OrganizationID != tenant.Organization.ID) {
			writeError(w, http.StatusBadRequest, "Projeto não encontrado")
			return
		} else if err != nil {
			s.logger.Error("buscar projeto", "error", err)
			writeError(w, http.StatusInternalServerError, "Erro ao criar regra")
			return
		}
		if p, ok := principalFromContext(ctx); ok && !p.CanMaintainProject(proj.OrganizationID, proj.GroupID, proj.ID) {
			writeError(w, http.StatusForbidden, "Sem permissão para criar regra neste projeto")
			return
		}
	} else {
		if p, ok := principalFromContext(ctx); ok && !p.IsAdmin() {
			writeError(w, http.StatusForbidden, "Apenas administradores podem criar regras padrão da organização")
			return
		}
	}

	created, err := s.store.Queries.CreateAlertRule(ctx, sqlc.CreateAlertRuleParams{
		OrganizationID:   tenant.Organization.ID,
		ProjectID:        projectID,
		ChannelID:        channelID,
		MinSeverity:      minSev,
		IncludeKev:       includeKev,
		IncludeDev:       includeDev,
		NotifyOnboarding: notifyOnboarding,
	})
	if err != nil {
		s.logger.Error("criar regra de alerta", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao criar regra")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{"rule": toAlertRuleDTO(created)})
}

func (s *Server) handleDeleteAlertRule(w http.ResponseWriter, r *http.Request) {
	if p, ok := principalFromContext(r.Context()); ok && !p.IsMaintainerSomewhere() {
		writeError(w, http.StatusForbidden, "Sem permissão para excluir regras de alerta")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Regra não encontrada")
		return
	}

	deletedID, err := s.store.Queries.DeleteAlertRule(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Regra não encontrada")
		return
	}
	if err != nil {
		s.logger.Error("excluir regra", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao excluir regra")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": deletedID})
}
