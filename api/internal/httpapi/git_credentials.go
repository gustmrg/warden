package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"warden/api/internal/githubapp"
	"warden/api/internal/store/sqlc"
)

type gitCredentialDTO struct {
	ID                   uuid.UUID              `json:"id"`
	Provider             string                 `json:"provider"`
	Kind                 sqlc.GitCredentialKind `json:"kind"`
	Name                 string                 `json:"name"`
	AccessScope          sqlc.GitAccessScope    `json:"accessScope"`
	TokenHint            string                 `json:"tokenHint"`
	GitHubAppID          *int64                 `json:"githubAppId,omitempty"`
	GitHubInstallationID *int64                 `json:"githubInstallationId,omitempty"`
	GitHubBotLogin       *string                `json:"githubBotLogin,omitempty"`
	ProjectCount         int64                  `json:"projectCount"`
	CreatedAt            time.Time              `json:"createdAt"`
	UpdatedAt            time.Time              `json:"updatedAt"`
}

func gitCredentialFromModel(c sqlc.GitCredential, projectCount int64) gitCredentialDTO {
	return gitCredentialDTO{
		ID:                   c.ID,
		Provider:             c.Provider,
		Kind:                 c.Kind,
		Name:                 c.Name,
		AccessScope:          c.AccessScope,
		TokenHint:            c.TokenHint,
		GitHubAppID:          c.GithubAppID,
		GitHubInstallationID: c.GithubInstallationID,
		GitHubBotLogin:       c.GithubBotLogin,
		ProjectCount:         projectCount,
		CreatedAt:            c.CreatedAt,
		UpdatedAt:            c.UpdatedAt,
	}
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

func parseGitCredentialKind(raw string) (sqlc.GitCredentialKind, bool) {
	switch strings.TrimSpace(raw) {
	case "", string(sqlc.GitCredentialKindToken):
		return sqlc.GitCredentialKindToken, true
	case string(sqlc.GitCredentialKindGithubApp):
		return sqlc.GitCredentialKindGithubApp, true
	default:
		return "", false
	}
}

const maxGitHubAppPrivateKeyBytes = 16 * 1024

// githubAppSetup is what Warden stores for a GitHub App credential after checking it with GitHub.
type githubAppSetup struct {
	accessScope sqlc.GitAccessScope
	tokenHint   string
	botLogin    string
	botUserID   int64
}

// inspectGitHubApp validates the private key locally, then asks GitHub for the App's bot and the
// installation's permissions. It writes the error response and returns false on failure.
func (s *Server) inspectGitHubApp(w http.ResponseWriter, r *http.Request, creds githubapp.Credentials) (githubAppSetup, bool) {
	if creds.AppID <= 0 || creds.InstallationID <= 0 {
		writeError(w, http.StatusBadRequest, "GitHub App ID and installation ID are required")
		return githubAppSetup{}, false
	}
	if len(creds.PrivateKeyPEM) > maxGitHubAppPrivateKeyBytes {
		writeError(w, http.StatusBadRequest, "Invalid private key")
		return githubAppSetup{}, false
	}
	if _, err := githubapp.ParsePrivateKey(creds.PrivateKeyPEM); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid private key: use the .pem file GitHub generated for the App")
		return githubAppSetup{}, false
	}
	if s.githubApps == nil {
		writeError(w, http.StatusServiceUnavailable, "GitHub App credentials are not available on this server")
		return githubAppSetup{}, false
	}
	inst, err := s.githubApps.Inspect(r.Context(), creds)
	if err != nil {
		s.logger.Warn("inspect GitHub App", "appId", creds.AppID, "installationId", creds.InstallationID, "error", err)
		writeError(w, http.StatusBadRequest, "GitHub App check failed: "+err.Error())
		return githubAppSetup{}, false
	}
	scope := sqlc.GitAccessScopeRead
	if inst.CanWrite {
		scope = sqlc.GitAccessScopeReadWrite
	}
	return githubAppSetup{
		accessScope: scope,
		tokenHint:   fmt.Sprintf("%s · installation %d", inst.Bot.Login, creds.InstallationID),
		botLogin:    inst.Bot.Login,
		botUserID:   inst.Bot.UserID,
	}, true
}

func (s *Server) handleListGitCredentials(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if p, ok := principalFromContext(ctx); ok && !p.IsMaintainerSomewhere() {
		writeError(w, http.StatusForbidden, "No permission to list Git credentials")
		return
	}
	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list credentials")
		return
	}

	rows, err := s.store.Queries.ListGitCredentialsByOrg(ctx, orgID)
	if err != nil {
		s.logger.Error("list git credentials", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list credentials")
		return
	}

	credentials := make([]gitCredentialDTO, 0, len(rows))
	for _, row := range rows {
		credentials = append(credentials, gitCredentialDTO{
			ID:                   row.ID,
			Provider:             row.Provider,
			Kind:                 row.Kind,
			Name:                 row.Name,
			AccessScope:          row.AccessScope,
			TokenHint:            row.TokenHint,
			GitHubAppID:          row.GithubAppID,
			GitHubInstallationID: row.GithubInstallationID,
			GitHubBotLogin:       row.GithubBotLogin,
			ProjectCount:         row.ProjectCount,
			CreatedAt:            row.CreatedAt,
			UpdatedAt:            row.UpdatedAt,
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
		writeError(w, http.StatusForbidden, "Only admins can manage Git credentials")
		return
	}
	var body struct {
		Name                 string `json:"name"`
		Provider             string `json:"provider"`
		Kind                 string `json:"kind"`
		AccessScope          string `json:"accessScope"`
		Token                string `json:"token"`
		GitHubAppID          int64  `json:"githubAppId"`
		GitHubInstallationID int64  `json:"githubInstallationId"`
		PrivateKey           string `json:"privateKey"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}

	name := strings.TrimSpace(body.Name)
	provider := strings.TrimSpace(body.Provider)
	if provider == "" {
		provider = "github"
	}
	kind, ok := parseGitCredentialKind(body.Kind)
	if !ok {
		writeError(w, http.StatusBadRequest, "Invalid kind; use token or github_app")
		return
	}
	if len(name) < 1 || len(name) > 80 {
		writeError(w, http.StatusBadRequest, "Name must be between 1 and 80 characters")
		return
	}
	if provider != "github" {
		writeError(w, http.StatusBadRequest, "Invalid provider; only github is supported")
		return
	}
	if s.secrets == nil || !s.secrets.Configured() {
		writeError(w, http.StatusServiceUnavailable, "ENCRYPTION_KEY is not configured on the server")
		return
	}

	params := sqlc.CreateGitCredentialParams{
		Provider: provider,
		Kind:     kind,
		Name:     name,
	}
	var secret string
	if kind == sqlc.GitCredentialKindGithubApp {
		secret = strings.TrimSpace(body.PrivateKey)
		setup, ok := s.inspectGitHubApp(w, r, githubapp.Credentials{
			AppID:          body.GitHubAppID,
			InstallationID: body.GitHubInstallationID,
			PrivateKeyPEM:  secret,
		})
		if !ok {
			return
		}
		params.AccessScope = setup.accessScope
		params.TokenHint = setup.tokenHint
		params.GithubAppID = &body.GitHubAppID
		params.GithubInstallationID = &body.GitHubInstallationID
		params.GithubBotLogin = &setup.botLogin
		params.GithubBotUserID = &setup.botUserID
	} else {
		accessScope, ok := parseGitAccessScope(body.AccessScope)
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid accessScope; use read or read_write")
			return
		}
		secret = strings.TrimSpace(body.Token)
		if !validateGitToken(secret) {
			writeError(w, http.StatusBadRequest, "Invalid token")
			return
		}
		params.AccessScope = accessScope
		params.TokenHint = maskGitToken(secret)
	}

	encrypted, err := s.secrets.Encrypt(secret)
	if err != nil {
		s.logger.Error("encrypt git credential", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to encrypt credential")
		return
	}
	params.TokenEncrypted = encrypted

	ctx := r.Context()
	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to create credential")
		return
	}
	params.OrganizationID = orgID

	created, err := s.store.Queries.CreateGitCredential(ctx, params)
	if err != nil {
		s.logger.Error("create git credential", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to create credential")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"credential": gitCredentialFromModel(created, 0),
	})
}

func (s *Server) handleUpdateGitCredential(w http.ResponseWriter, r *http.Request) {
	if p, ok := principalFromContext(r.Context()); ok && !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Only admins can manage Git credentials")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Credential not found")
		return
	}

	var body struct {
		Name                 *string `json:"name"`
		AccessScope          *string `json:"accessScope"`
		Token                *string `json:"token"`
		GitHubInstallationID *int64  `json:"githubInstallationId"`
		PrivateKey           *string `json:"privateKey"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}

	ctx := r.Context()
	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update credential")
		return
	}
	current, err := s.store.Queries.GetGitCredentialByIDAndOrg(ctx, sqlc.GetGitCredentialByIDAndOrgParams{
		ID:             id,
		OrganizationID: orgID,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Credential not found")
		return
	}
	if err != nil {
		s.logger.Error("get git credential", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update credential")
		return
	}
	isApp := current.Kind == sqlc.GitCredentialKindGithubApp
	if isApp && (body.Token != nil || body.AccessScope != nil) {
		writeError(w, http.StatusBadRequest, "GitHub App credentials take a private key and installation ID; access comes from the installation's permissions")
		return
	}
	if !isApp && (body.PrivateKey != nil || body.GitHubInstallationID != nil) {
		writeError(w, http.StatusBadRequest, "Only GitHub App credentials take a private key or installation ID")
		return
	}

	params := sqlc.UpdateGitCredentialParams{
		ID:                   id,
		Name:                 current.Name,
		AccessScope:          current.AccessScope,
		TokenEncrypted:       current.TokenEncrypted,
		TokenHint:            current.TokenHint,
		GithubInstallationID: current.GithubInstallationID,
		GithubBotLogin:       current.GithubBotLogin,
		GithubBotUserID:      current.GithubBotUserID,
	}
	if body.Name != nil {
		trimmed := strings.TrimSpace(*body.Name)
		if len(trimmed) < 1 || len(trimmed) > 80 {
			writeError(w, http.StatusBadRequest, "Name must be between 1 and 80 characters")
			return
		}
		params.Name = trimmed
	}

	var newSecret *string
	switch {
	case isApp && (body.PrivateKey != nil || body.GitHubInstallationID != nil):
		if s.secrets == nil || !s.secrets.Configured() {
			writeError(w, http.StatusServiceUnavailable, "ENCRYPTION_KEY is not configured on the server")
			return
		}
		key := ""
		if body.PrivateKey != nil {
			key = strings.TrimSpace(*body.PrivateKey)
			newSecret = &key
		} else if key, err = s.secrets.Decrypt(current.TokenEncrypted); err != nil {
			writeError(w, http.StatusInternalServerError, "Failed to decrypt stored private key")
			return
		}
		installationID := *current.GithubInstallationID
		if body.GitHubInstallationID != nil {
			installationID = *body.GitHubInstallationID
		}
		setup, ok := s.inspectGitHubApp(w, r, githubapp.Credentials{
			AppID:          *current.GithubAppID,
			InstallationID: installationID,
			PrivateKeyPEM:  key,
		})
		if !ok {
			return
		}
		params.AccessScope = setup.accessScope
		params.TokenHint = setup.tokenHint
		params.GithubInstallationID = &installationID
		params.GithubBotLogin = &setup.botLogin
		params.GithubBotUserID = &setup.botUserID
	case !isApp:
		if body.AccessScope != nil {
			parsed, ok := parseGitAccessScope(*body.AccessScope)
			if !ok {
				writeError(w, http.StatusBadRequest, "Invalid accessScope; use read or read_write")
				return
			}
			params.AccessScope = parsed
		}
		if body.Token != nil {
			trimmed := strings.TrimSpace(*body.Token)
			if !validateGitToken(trimmed) {
				writeError(w, http.StatusBadRequest, "Invalid token")
				return
			}
			if s.secrets == nil || !s.secrets.Configured() {
				writeError(w, http.StatusServiceUnavailable, "ENCRYPTION_KEY is not configured on the server")
				return
			}
			newSecret = &trimmed
			params.TokenHint = maskGitToken(trimmed)
		}
	}

	if current.AccessScope == sqlc.GitAccessScopeReadWrite && params.AccessScope == sqlc.GitAccessScopeRead {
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

	if newSecret != nil {
		enc, err := s.secrets.Encrypt(*newSecret)
		if err != nil {
			s.logger.Error("encrypt git credential", "error", err)
			writeError(w, http.StatusInternalServerError, "Failed to encrypt credential")
			return
		}
		params.TokenEncrypted = enc
	}

	updated, err := s.store.Queries.UpdateGitCredential(ctx, params)
	if err != nil {
		s.logger.Error("update git credential", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update credential")
		return
	}

	count, err := s.store.Queries.CountProjectsUsingGitCredential(ctx, &id)
	if err != nil {
		s.logger.Error("count git credential projects", "error", err)
		count = 0
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"credential": gitCredentialFromModel(updated, count),
	})
}

func (s *Server) handleDeleteGitCredential(w http.ResponseWriter, r *http.Request) {
	if p, ok := principalFromContext(r.Context()); ok && !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Only admins can delete Git credentials")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Credential not found")
		return
	}
	ctx := r.Context()
	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to delete credential")
		return
	}
	if _, err := s.store.Queries.GetGitCredentialByIDAndOrg(ctx, sqlc.GetGitCredentialByIDAndOrgParams{
		ID:             id,
		OrganizationID: orgID,
	}); errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Credential not found")
		return
	} else if err != nil {
		s.logger.Error("get git credential", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to delete credential")
		return
	}

	count, err := s.store.Queries.CountProjectsUsingGitCredential(ctx, &id)
	if err != nil {
		s.logger.Error("check git credential usage", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to delete credential")
		return
	}
	if count > 0 {
		writeError(w, http.StatusConflict, fmt.Sprintf("Credential is used by %d project(s); unlink it from those projects before deleting it.", count))
		return
	}

	deletedID, err := s.store.Queries.DeleteGitCredential(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Credential not found")
		return
	}
	if err != nil {
		s.logger.Error("delete git credential", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to delete credential")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": deletedID})
}
