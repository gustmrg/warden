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

type gitCredentialDTO struct {
	ID           uuid.UUID           `json:"id"`
	Provider     string              `json:"provider"`
	Name         string              `json:"name"`
	AccessScope  sqlc.GitAccessScope `json:"accessScope"`
	TokenHint    string              `json:"tokenHint"`
	ProjectCount int64               `json:"projectCount"`
	CreatedAt    time.Time           `json:"createdAt"`
	UpdatedAt    time.Time           `json:"updatedAt"`
}

func maskGitToken(token string) string {
	if len(token) < 12 {
		return "••••"
	}
	return token[:4] + "••••" + token[len(token)-4:]
}

func validateGitToken(token string) bool {
	if len(token) == 0 || len(token) > 500 {
		return false
	}
	return !strings.ContainsAny(token, " \t\r\n")
}

func parseGitAccessScope(raw string) (sqlc.GitAccessScope, bool) {
	switch strings.TrimSpace(raw) {
	case "", string(sqlc.GitAccessScopeRead):
		return sqlc.GitAccessScopeRead, true
	case string(sqlc.GitAccessScopeReadWrite):
		return sqlc.GitAccessScopeReadWrite, true
	default:
		return "", false
	}
}

func (s *Server) handleListGitCredentials(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if p, ok := principalFromContext(ctx); ok && !p.IsMaintainerSomewhere() {
		writeError(w, http.StatusForbidden, "Sem permissão para listar credenciais Git")
		return
	}
	tenant, err := s.store.EnsureDefaultTenant(ctx)
	if err != nil {
		s.logger.Error("garantir tenant padrão", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao listar credenciais")
		return
	}

	rows, err := s.store.Queries.ListGitCredentialsByOrg(ctx, tenant.Organization.ID)
	if err != nil {
		s.logger.Error("listar credenciais git", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao listar credenciais")
		return
	}

	credentials := make([]gitCredentialDTO, 0, len(rows))
	for _, row := range rows {
		credentials = append(credentials, gitCredentialDTO{
			ID:           row.ID,
			Provider:     row.Provider,
			Name:         row.Name,
			AccessScope:  row.AccessScope,
			TokenHint:    row.TokenHint,
			ProjectCount: row.ProjectCount,
			CreatedAt:    row.CreatedAt,
			UpdatedAt:    row.UpdatedAt,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"credentials":           credentials,
		"encryptionConfigured":  s.secrets != nil && s.secrets.Configured(),
		"globalTokenConfigured": s.pull != nil && s.pull.HasDefaultToken(),
	})
}

func (s *Server) handleCreateGitCredential(w http.ResponseWriter, r *http.Request) {
	if p, ok := principalFromContext(r.Context()); ok && !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Apenas administradores podem gerenciar credenciais Git")
		return
	}
	var body struct {
		Name        string `json:"name"`
		Provider    string `json:"provider"`
		AccessScope string `json:"accessScope"`
		Token       string `json:"token"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Payload inválido")
		return
	}

	name := strings.TrimSpace(body.Name)
	provider := strings.TrimSpace(body.Provider)
	if provider == "" {
		provider = "github"
	}
	accessScope, ok := parseGitAccessScope(body.AccessScope)
	if !ok {
		writeError(w, http.StatusBadRequest, "Invalid accessScope; use read or read_write")
		return
	}
	token := strings.TrimSpace(body.Token)

	if len(name) < 1 || len(name) > 80 {
		writeError(w, http.StatusBadRequest, "Nome deve ter entre 1 e 80 caracteres")
		return
	}
	if provider != "github" {
		writeError(w, http.StatusBadRequest, "Provider inválido; apenas github é suportado")
		return
	}
	if !validateGitToken(token) {
		writeError(w, http.StatusBadRequest, "Token inválido")
		return
	}
	if s.secrets == nil || !s.secrets.Configured() {
		writeError(w, http.StatusServiceUnavailable, "ENCRYPTION_KEY não configurada no servidor")
		return
	}

	encrypted, err := s.secrets.Encrypt(token)
	if err != nil {
		s.logger.Error("criptografar credencial git", "error", err)
		writeError(w, http.StatusInternalServerError, "Falha ao criptografar token")
		return
	}

	ctx := r.Context()
	tenant, err := s.store.EnsureDefaultTenant(ctx)
	if err != nil {
		s.logger.Error("garantir tenant padrão", "error", err)
		writeError(w, http.StatusInternalServerError, "Falha ao criar credencial")
		return
	}

	created, err := s.store.Queries.CreateGitCredential(ctx, sqlc.CreateGitCredentialParams{
		OrganizationID: tenant.Organization.ID,
		Provider:       provider,
		Name:           name,
		AccessScope:    accessScope,
		TokenEncrypted: encrypted,
		TokenHint:      maskGitToken(token),
	})
	if err != nil {
		s.logger.Error("criar credencial git", "error", err)
		writeError(w, http.StatusInternalServerError, "Falha ao criar credencial")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"credential": gitCredentialDTO{
			ID:           created.ID,
			Provider:     created.Provider,
			Name:         created.Name,
			AccessScope:  created.AccessScope,
			TokenHint:    created.TokenHint,
			ProjectCount: 0,
			CreatedAt:    created.CreatedAt,
			UpdatedAt:    created.UpdatedAt,
		},
	})
}

func (s *Server) handleUpdateGitCredential(w http.ResponseWriter, r *http.Request) {
	if p, ok := principalFromContext(r.Context()); ok && !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Apenas administradores podem gerenciar credenciais Git")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Credencial não encontrada")
		return
	}

	var body struct {
		Name        *string `json:"name"`
		AccessScope *string `json:"accessScope"`
		Token       *string `json:"token"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Payload inválido")
		return
	}

	ctx := r.Context()
	current, err := s.store.Queries.GetGitCredentialByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Credencial não encontrada")
		return
	}
	if err != nil {
		s.logger.Error("buscar credencial git", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao atualizar credencial")
		return
	}

	name := current.Name
	if body.Name != nil {
		trimmed := strings.TrimSpace(*body.Name)
		if len(trimmed) < 1 || len(trimmed) > 80 {
			writeError(w, http.StatusBadRequest, "Nome deve ter entre 1 e 80 caracteres")
			return
		}
		name = trimmed
	}

	accessScope := current.AccessScope
	if body.AccessScope != nil {
		parsed, ok := parseGitAccessScope(*body.AccessScope)
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid accessScope; use read or read_write")
			return
		}
		if current.AccessScope == sqlc.GitAccessScopeReadWrite && parsed == sqlc.GitAccessScopeRead {
			remCount, err := s.store.Queries.CountProjectsUsingRemediationGitCredential(ctx, &id)
			if err != nil {
				s.logger.Error("check remediation credential usage", "error", err)
				writeError(w, http.StatusInternalServerError, "Failed to update credential")
				return
			}
			if remCount > 0 {
				writeError(w, http.StatusConflict, fmt.Sprintf("Credential is assigned for PR remediation on %d project(s); unlink it before changing scope to read-only.", remCount))
				return
			}
		}
		accessScope = parsed
	}

	tokenEncrypted := current.TokenEncrypted
	tokenHint := current.TokenHint
	if body.Token != nil {
		trimmed := strings.TrimSpace(*body.Token)
		if !validateGitToken(trimmed) {
			writeError(w, http.StatusBadRequest, "Token inválido")
			return
		}
		if s.secrets == nil || !s.secrets.Configured() {
			writeError(w, http.StatusServiceUnavailable, "ENCRYPTION_KEY não configurada no servidor")
			return
		}
		enc, err := s.secrets.Encrypt(trimmed)
		if err != nil {
			s.logger.Error("criptografar credencial git", "error", err)
			writeError(w, http.StatusInternalServerError, "Falha ao criptografar token")
			return
		}
		tokenEncrypted = enc
		tokenHint = maskGitToken(trimmed)
	}

	updated, err := s.store.Queries.UpdateGitCredential(ctx, sqlc.UpdateGitCredentialParams{
		ID:             id,
		Name:           name,
		AccessScope:    accessScope,
		TokenEncrypted: tokenEncrypted,
		TokenHint:      tokenHint,
	})
	if err != nil {
		s.logger.Error("atualizar credencial git", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao atualizar credencial")
		return
	}

	count, err := s.store.Queries.CountProjectsUsingGitCredential(ctx, &id)
	if err != nil {
		s.logger.Error("contar projetos da credencial git", "error", err)
		count = 0
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"credential": gitCredentialDTO{
			ID:           updated.ID,
			Provider:     updated.Provider,
			Name:         updated.Name,
			AccessScope:  updated.AccessScope,
			TokenHint:    updated.TokenHint,
			ProjectCount: count,
			CreatedAt:    updated.CreatedAt,
			UpdatedAt:    updated.UpdatedAt,
		},
	})
}

func (s *Server) handleDeleteGitCredential(w http.ResponseWriter, r *http.Request) {
	if p, ok := principalFromContext(r.Context()); ok && !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Apenas administradores podem excluir credenciais Git")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Credencial não encontrada")
		return
	}
	ctx := r.Context()

	count, err := s.store.Queries.CountProjectsUsingGitCredential(ctx, &id)
	if err != nil {
		s.logger.Error("verificar uso da credencial git", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao excluir credencial")
		return
	}
	if count > 0 {
		writeError(w, http.StatusConflict, fmt.Sprintf("Credencial em uso por %d projeto(s); desvincule-a dos projetos antes de excluir.", count))
		return
	}

	deletedID, err := s.store.Queries.DeleteGitCredential(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Credencial não encontrada")
		return
	}
	if err != nil {
		s.logger.Error("excluir credencial git", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao excluir credencial")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": deletedID})
}
