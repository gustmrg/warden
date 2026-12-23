package httpapi

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"warden/api/internal/safenet"
	"warden/api/internal/store/sqlc"
)

const (
	defaultLinearBaseURL = "https://api.linear.app"
	maxIntegrationConfig = 32 * 1024

	integrationChangedMessage = "Connection changed meanwhile; reload and try again"
)

type integrationConnectionDTO struct {
	ID           uuid.UUID                `json:"id"`
	Provider     sqlc.IntegrationProvider `json:"provider"`
	AuthKind     sqlc.IntegrationAuthKind `json:"authKind"`
	Name         string                   `json:"name"`
	BaseURL      string                   `json:"baseUrl"`
	TokenHint    string                   `json:"tokenHint"`
	Config       json.RawMessage          `json:"config"`
	WriteEnabled bool                     `json:"writeEnabled"`
	Status       sqlc.IntegrationStatus   `json:"status"`
	LastTestedAt *time.Time               `json:"lastTestedAt,omitempty"`
	LastSyncedAt *time.Time               `json:"lastSyncedAt,omitempty"`
	LastError    *string                  `json:"lastError,omitempty"`
	RevokedAt    *time.Time               `json:"revokedAt,omitempty"`
	CreatedAt    time.Time                `json:"createdAt"`
	UpdatedAt    time.Time                `json:"updatedAt"`
}

type integrationCredentialsPayload struct {
	APIKey   string `json:"apiKey,omitempty"`
	Email    string `json:"email,omitempty"`
	APIToken string `json:"apiToken,omitempty"`
}

type integrationCredentialInput struct {
	AuthKind string `json:"authKind"`
	APIKey   string `json:"apiKey"`
	Email    string `json:"email"`
	APIToken string `json:"apiToken"`
}

func normalizeJSONObject(raw []byte) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage(`{}`)
	}
	return json.RawMessage(raw)
}

func integrationDTOFromListRow(r sqlc.ListIntegrationConnectionsByOrgRow) integrationConnectionDTO {
	return integrationConnectionDTO{
		ID:           r.ID,
		Provider:     r.Provider,
		AuthKind:     r.AuthKind,
		Name:         r.Name,
		BaseURL:      r.BaseUrl,
		TokenHint:    r.TokenHint,
		Config:       normalizeJSONObject(r.ConfigJson),
		WriteEnabled: r.WriteEnabled,
		Status:       r.Status,
		LastTestedAt: r.LastTestedAt,
		LastSyncedAt: r.LastSyncedAt,
		LastError:    r.LastError,
		RevokedAt:    r.RevokedAt,
		CreatedAt:    r.CreatedAt,
		UpdatedAt:    r.UpdatedAt,
	}
}

func integrationDTOFromCreateRow(r sqlc.CreateIntegrationConnectionRow) integrationConnectionDTO {
	return integrationConnectionDTO{
		ID:           r.ID,
		Provider:     r.Provider,
		AuthKind:     r.AuthKind,
		Name:         r.Name,
		BaseURL:      r.BaseUrl,
		TokenHint:    r.TokenHint,
		Config:       normalizeJSONObject(r.ConfigJson),
		WriteEnabled: r.WriteEnabled,
		Status:       r.Status,
		LastTestedAt: r.LastTestedAt,
		LastSyncedAt: r.LastSyncedAt,
		LastError:    r.LastError,
		RevokedAt:    r.RevokedAt,
		CreatedAt:    r.CreatedAt,
		UpdatedAt:    r.UpdatedAt,
	}
}

func integrationDTOFromUpdateRow(r sqlc.UpdateIntegrationConnectionRow) integrationConnectionDTO {
	return integrationConnectionDTO{
		ID:           r.ID,
		Provider:     r.Provider,
		AuthKind:     r.AuthKind,
		Name:         r.Name,
		BaseURL:      r.BaseUrl,
		TokenHint:    r.TokenHint,
		Config:       normalizeJSONObject(r.ConfigJson),
		WriteEnabled: r.WriteEnabled,
		Status:       r.Status,
		LastTestedAt: r.LastTestedAt,
		LastSyncedAt: r.LastSyncedAt,
		LastError:    r.LastError,
		RevokedAt:    r.RevokedAt,
		CreatedAt:    r.CreatedAt,
		UpdatedAt:    r.UpdatedAt,
	}
}

func integrationDTOFromRotateRow(r sqlc.RotateIntegrationConnectionCredentialsRow) integrationConnectionDTO {
	return integrationConnectionDTO{
		ID:           r.ID,
		Provider:     r.Provider,
		AuthKind:     r.AuthKind,
		Name:         r.Name,
		BaseURL:      r.BaseUrl,
		TokenHint:    r.TokenHint,
		Config:       normalizeJSONObject(r.ConfigJson),
		WriteEnabled: r.WriteEnabled,
		Status:       r.Status,
		LastTestedAt: r.LastTestedAt,
		LastSyncedAt: r.LastSyncedAt,
		LastError:    r.LastError,
		RevokedAt:    r.RevokedAt,
		CreatedAt:    r.CreatedAt,
		UpdatedAt:    r.UpdatedAt,
	}
}

func integrationDTOFromRevokeRow(r sqlc.RevokeIntegrationConnectionRow) integrationConnectionDTO {
	return integrationConnectionDTO{
		ID:           r.ID,
		Provider:     r.Provider,
		AuthKind:     r.AuthKind,
		Name:         r.Name,
		BaseURL:      r.BaseUrl,
		TokenHint:    r.TokenHint,
		Config:       normalizeJSONObject(r.ConfigJson),
		WriteEnabled: r.WriteEnabled,
		Status:       r.Status,
		LastTestedAt: r.LastTestedAt,
		LastSyncedAt: r.LastSyncedAt,
		LastError:    r.LastError,
		RevokedAt:    r.RevokedAt,
		CreatedAt:    r.CreatedAt,
		UpdatedAt:    r.UpdatedAt,
	}
}

func integrationDTOFromTestRow(r sqlc.RecordIntegrationConnectionTestResultRow) integrationConnectionDTO {
	return integrationConnectionDTO{
		ID:           r.ID,
		Provider:     r.Provider,
		AuthKind:     r.AuthKind,
		Name:         r.Name,
		BaseURL:      r.BaseUrl,
		TokenHint:    r.TokenHint,
		Config:       normalizeJSONObject(r.ConfigJson),
		WriteEnabled: r.WriteEnabled,
		Status:       r.Status,
		LastTestedAt: r.LastTestedAt,
		LastSyncedAt: r.LastSyncedAt,
		LastError:    r.LastError,
		RevokedAt:    r.RevokedAt,
		CreatedAt:    r.CreatedAt,
		UpdatedAt:    r.UpdatedAt,
	}
}

func parseIntegrationProvider(raw string) (sqlc.IntegrationProvider, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case string(sqlc.IntegrationProviderJira):
		return sqlc.IntegrationProviderJira, true
	case string(sqlc.IntegrationProviderLinear):
		return sqlc.IntegrationProviderLinear, true
	case string(sqlc.IntegrationProviderGitlab):
		return sqlc.IntegrationProviderGitlab, true
	default:
		return "", false
	}
}

func validateIntegrationSecret(secret string) bool {
	return len(secret) > 0 && len(secret) <= 2000 && !strings.ContainsAny(secret, "\r\n")
}

func buildIntegrationCredentials(provider sqlc.IntegrationProvider, in integrationCredentialInput) (sqlc.IntegrationAuthKind, string, string, string) {
	rawKind := strings.ToLower(strings.TrimSpace(in.AuthKind))
	if rawKind == string(sqlc.IntegrationAuthKindOauth2) {
		return "", "", "", "OAuth 2.0 is not yet supported; use api_key or basic_token"
	}

	var kind sqlc.IntegrationAuthKind
	switch provider {
	case sqlc.IntegrationProviderJira:
		if rawKind == "" {
			kind = sqlc.IntegrationAuthKindBasicToken
		} else if rawKind == string(sqlc.IntegrationAuthKindBasicToken) {
			kind = sqlc.IntegrationAuthKindBasicToken
		} else {
			return "", "", "", "Jira Cloud connections require basic_token authentication (email and API token)"
		}
	case sqlc.IntegrationProviderLinear, sqlc.IntegrationProviderGitlab:
		if rawKind == "" {
			kind = sqlc.IntegrationAuthKindApiKey
		} else if rawKind == string(sqlc.IntegrationAuthKindApiKey) {
			kind = sqlc.IntegrationAuthKindApiKey
		} else {
			return "", "", "", fmt.Sprintf("%s connections require api_key authentication", provider)
		}
	default:
		return "", "", "", "Unsupported integration provider"
	}

	var payload integrationCredentialsPayload
	var hint string
	switch kind {
	case sqlc.IntegrationAuthKindApiKey:
		apiKey := strings.TrimSpace(in.APIKey)
		if !validateIntegrationSecret(apiKey) || strings.ContainsAny(apiKey, " \t") {
			return "", "", "", "A valid API key is required"
		}
		payload = integrationCredentialsPayload{APIKey: apiKey}
		hint = maskGitToken(apiKey)
	case sqlc.IntegrationAuthKindBasicToken:
		email := strings.TrimSpace(in.Email)
		if _, err := mail.ParseAddress(email); err != nil || len(email) > 254 {
			return "", "", "", "A valid account email is required for Jira Cloud"
		}
		apiToken := strings.TrimSpace(in.APIToken)
		if !validateIntegrationSecret(apiToken) || strings.ContainsAny(apiToken, " \t") {
			return "", "", "", "A valid Jira API token is required"
		}
		payload = integrationCredentialsPayload{Email: email, APIToken: apiToken}
		hint = fmt.Sprintf("%s · %s", email, maskGitToken(apiToken))
	}

	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", "", "", "Failed to encode credentials"
	}
	return kind, string(encoded), hint, ""
}

func validateIntegrationConfigJSON(raw json.RawMessage) ([]byte, bool) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return []byte(`{}`), true
	}
	if len(raw) > maxIntegrationConfig {
		return nil, false
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return nil, false
	}
	cleaned, err := json.Marshal(obj)
	if err != nil {
		return nil, false
	}
	return cleaned, true
}

func (s *Server) normalizeIntegrationBaseURL(provider sqlc.IntegrationProvider, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" && provider == sqlc.IntegrationProviderLinear {
		trimmed = defaultLinearBaseURL
	}
	if trimmed == "" {
		return "", errors.New("baseUrl is required")
	}
	u, err := safenet.ValidateIntegrationURL(trimmed, s.integrationNetOpts.AllowedHosts)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func sameIntegrationOrigin(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	if errA != nil || errB != nil {
		return false
	}
	port := func(u *url.URL) string {
		if u.Port() == "" && u.Scheme == "https" {
			return "443"
		}
		return u.Port()
	}
	return ua.Scheme == ub.Scheme && strings.EqualFold(ua.Hostname(), ub.Hostname()) && port(ua) == port(ub)
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func (s *Server) handleListIntegrations(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if p, ok := principalFromContext(ctx); ok && !p.IsMaintainerSomewhere() {
		writeError(w, http.StatusForbidden, "No permission to list integration connections")
		return
	}
	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list integration connections")
		return
	}

	rows, err := s.store.Queries.ListIntegrationConnectionsByOrg(ctx, orgID)
	if err != nil {
		s.logger.Error("list integration connections", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list integration connections")
		return
	}

	connections := make([]integrationConnectionDTO, 0, len(rows))
	for _, row := range rows {
		connections = append(connections, integrationDTOFromListRow(row))
	}

	allowedHosts := s.integrationAllowedHosts
	if allowedHosts == nil {
		allowedHosts = []string{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"connections":          connections,
		"encryptionConfigured": s.secrets != nil && s.secrets.Configured(),
		"allowedHosts":         allowedHosts,
	})
}

func (s *Server) handleCreateIntegration(w http.ResponseWriter, r *http.Request) {
	if p, ok := principalFromContext(r.Context()); ok && !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Only admins can manage integration connections")
		return
	}

	var body struct {
		Provider     string          `json:"provider"`
		AuthKind     string          `json:"authKind"`
		Name         string          `json:"name"`
		BaseURL      string          `json:"baseUrl"`
		APIKey       string          `json:"apiKey"`
		Email        string          `json:"email"`
		APIToken     string          `json:"apiToken"`
		Config       json.RawMessage `json:"config"`
		WriteEnabled bool            `json:"writeEnabled"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}

	if body.WriteEnabled {
		writeError(w, http.StatusBadRequest, "External writes start disabled; test the connection before enabling writes")
		return
	}

	provider, ok := parseIntegrationProvider(body.Provider)
	if !ok {
		writeError(w, http.StatusBadRequest, "Invalid provider; use jira, linear, or gitlab")
		return
	}

	name := strings.TrimSpace(body.Name)
	if len(name) < 1 || len(name) > 80 {
		writeError(w, http.StatusBadRequest, "Name must be between 1 and 80 characters")
		return
	}

	baseURL, err := s.normalizeIntegrationBaseURL(provider, body.BaseURL)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	configBytes, ok := validateIntegrationConfigJSON(body.Config)
	if !ok {
		writeError(w, http.StatusBadRequest, "Invalid config; expected a JSON object up to 32 KiB")
		return
	}

	authKind, rawCredsJSON, tokenHint, msg := buildIntegrationCredentials(provider, integrationCredentialInput{
		AuthKind: body.AuthKind,
		APIKey:   body.APIKey,
		Email:    body.Email,
		APIToken: body.APIToken,
	})
	if msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}

	if s.secrets == nil || !s.secrets.Configured() {
		writeError(w, http.StatusServiceUnavailable, "ENCRYPTION_KEY is not configured on the server")
		return
	}

	encrypted, err := s.secrets.Encrypt(rawCredsJSON)
	if err != nil {
		s.logger.Error("encrypt integration credentials", "provider", provider, "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to encrypt credentials")
		return
	}

	ctx := r.Context()
	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to create integration connection")
		return
	}

	created, err := s.store.Queries.CreateIntegrationConnection(ctx, sqlc.CreateIntegrationConnectionParams{
		OrganizationID:       orgID,
		Provider:             provider,
		AuthKind:             authKind,
		Name:                 name,
		BaseUrl:              baseURL,
		CredentialsEncrypted: encrypted,
		TokenHint:            tokenHint,
		ConfigJson:           configBytes,
		WriteEnabled:         false,
		Status:               sqlc.IntegrationStatusActive,
	})
	if isUniqueViolation(err) {
		writeError(w, http.StatusConflict, "A connection with this name already exists")
		return
	}
	if err != nil {
		s.logger.Error("create integration connection", "provider", provider, "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to create integration connection")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"connection": integrationDTOFromCreateRow(created),
	})
}

func (s *Server) handleUpdateIntegration(w http.ResponseWriter, r *http.Request) {
	if p, ok := principalFromContext(r.Context()); ok && !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Only admins can manage integration connections")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Connection not found")
		return
	}

	var body struct {
		Name         *string          `json:"name"`
		BaseURL      *string          `json:"baseUrl"`
		Config       *json.RawMessage `json:"config"`
		WriteEnabled *bool            `json:"writeEnabled"`
		APIKey       string           `json:"apiKey"`
		Email        string           `json:"email"`
		APIToken     string           `json:"apiToken"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}

	ctx := r.Context()
	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update integration connection")
		return
	}

	current, err := s.store.Queries.GetIntegrationConnectionByIDAndOrg(ctx, sqlc.GetIntegrationConnectionByIDAndOrgParams{
		ID:             id,
		OrganizationID: orgID,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Connection not found")
		return
	}
	if err != nil {
		s.logger.Error("get integration connection", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update integration connection")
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

	baseURL := current.BaseUrl
	if body.BaseURL != nil {
		normalized, err := s.normalizeIntegrationBaseURL(current.Provider, *body.BaseURL)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		baseURL = normalized
	}

	configBytes := current.ConfigJson
	if body.Config != nil {
		validated, ok := validateIntegrationConfigJSON(*body.Config)
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid config; expected a JSON object up to 32 KiB")
			return
		}
		configBytes = validated
	}

	writeEnabled := current.WriteEnabled
	if body.WriteEnabled != nil {
		if *body.WriteEnabled && current.Status == sqlc.IntegrationStatusRevoked {
			writeError(w, http.StatusBadRequest, "Cannot enable writes on a revoked connection; rotate credentials first")
			return
		}
		writeEnabled = *body.WriteEnabled
	}

	originChanged := !sameIntegrationOrigin(current.BaseUrl, baseURL)
	hasCredentials := body.APIKey != "" || body.Email != "" || body.APIToken != ""
	if hasCredentials && !originChanged {
		writeError(w, http.StatusBadRequest, "Credentials can only be sent here when the base URL host changes; use the rotate endpoint instead")
		return
	}

	var authKind sqlc.IntegrationAuthKind
	var encrypted, tokenHint string
	if originChanged {
		if !hasCredentials {
			writeError(w, http.StatusBadRequest, "Changing the base URL host requires new credentials; the saved ones are never sent to another host")
			return
		}
		if body.WriteEnabled != nil && *body.WriteEnabled {
			writeError(w, http.StatusBadRequest, "Writes cannot be enabled while changing the base URL host; test the connection first")
			return
		}
		writeEnabled = false

		var rawCredsJSON, msg string
		authKind, rawCredsJSON, tokenHint, msg = buildIntegrationCredentials(current.Provider, integrationCredentialInput{
			APIKey:   body.APIKey,
			Email:    body.Email,
			APIToken: body.APIToken,
		})
		if msg != "" {
			writeError(w, http.StatusBadRequest, msg)
			return
		}
		if s.secrets == nil || !s.secrets.Configured() {
			writeError(w, http.StatusServiceUnavailable, "ENCRYPTION_KEY is not configured on the server")
			return
		}
		encrypted, err = s.secrets.Encrypt(rawCredsJSON)
		if err != nil {
			s.logger.Error("encrypt integration credentials", "connectionId", id, "error", err)
			writeError(w, http.StatusInternalServerError, "Failed to encrypt credentials")
			return
		}
	}

	if writeEnabled && !current.WriteEnabled && (current.Status != sqlc.IntegrationStatusActive || current.LastTestedAt == nil) {
		writeError(w, http.StatusBadRequest, "Test the connection successfully before enabling writes")
		return
	}

	var connection integrationConnectionDTO
	err = s.store.WithTx(ctx, func(q *sqlc.Queries) error {
		updated, err := q.UpdateIntegrationConnection(ctx, sqlc.UpdateIntegrationConnectionParams{
			ID:                   current.ID,
			OrganizationID:       orgID,
			CredentialsEncrypted: current.CredentialsEncrypted,
			Name:                 name,
			BaseUrl:              baseURL,
			ConfigJson:           configBytes,
			WriteEnabled:         writeEnabled,
		})
		if err != nil {
			return err
		}
		connection = integrationDTOFromUpdateRow(updated)
		if !originChanged {
			return nil
		}
		rotated, err := q.RotateIntegrationConnectionCredentials(ctx, sqlc.RotateIntegrationConnectionCredentialsParams{
			ID:                           current.ID,
			OrganizationID:               orgID,
			AuthKind:                     authKind,
			CredentialsEncrypted:         encrypted,
			PreviousCredentialsEncrypted: current.CredentialsEncrypted,
			TokenHint:                    tokenHint,
		})
		if err != nil {
			return err
		}
		connection = integrationDTOFromRotateRow(rotated)
		return nil
	})
	if isUniqueViolation(err) {
		writeError(w, http.StatusConflict, "A connection with this name already exists")
		return
	}
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusConflict, integrationChangedMessage)
		return
	}
	if err != nil {
		s.logger.Error("update integration connection", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update integration connection")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"connection": connection,
	})
}

func (s *Server) handleRotateIntegration(w http.ResponseWriter, r *http.Request) {
	if p, ok := principalFromContext(r.Context()); ok && !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Only admins can rotate integration credentials")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Connection not found")
		return
	}

	var body integrationCredentialInput
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}

	ctx := r.Context()
	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to rotate credentials")
		return
	}

	current, err := s.store.Queries.GetIntegrationConnectionByIDAndOrg(ctx, sqlc.GetIntegrationConnectionByIDAndOrgParams{
		ID:             id,
		OrganizationID: orgID,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Connection not found")
		return
	}
	if err != nil {
		s.logger.Error("get integration connection", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to rotate credentials")
		return
	}

	authKind, rawCredsJSON, tokenHint, msg := buildIntegrationCredentials(current.Provider, body)
	if msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}

	if s.secrets == nil || !s.secrets.Configured() {
		writeError(w, http.StatusServiceUnavailable, "ENCRYPTION_KEY is not configured on the server")
		return
	}
	encrypted, err := s.secrets.Encrypt(rawCredsJSON)
	if err != nil {
		s.logger.Error("encrypt rotated integration credentials", "connectionId", id, "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to encrypt credentials")
		return
	}

	rotated, err := s.store.Queries.RotateIntegrationConnectionCredentials(ctx, sqlc.RotateIntegrationConnectionCredentialsParams{
		ID:                           current.ID,
		OrganizationID:               orgID,
		AuthKind:                     authKind,
		CredentialsEncrypted:         encrypted,
		PreviousCredentialsEncrypted: current.CredentialsEncrypted,
		TokenHint:                    tokenHint,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusConflict, integrationChangedMessage)
		return
	}
	if err != nil {
		s.logger.Error("rotate integration credentials", "connectionId", id, "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to rotate credentials")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"connection": integrationDTOFromRotateRow(rotated),
	})
}

func (s *Server) handleRevokeIntegration(w http.ResponseWriter, r *http.Request) {
	if p, ok := principalFromContext(r.Context()); ok && !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Only admins can revoke integration credentials")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Connection not found")
		return
	}

	ctx := r.Context()
	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to revoke connection")
		return
	}

	revoked, err := s.store.Queries.RevokeIntegrationConnection(ctx, sqlc.RevokeIntegrationConnectionParams{
		ID:             id,
		OrganizationID: orgID,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Connection not found")
		return
	}
	if err != nil {
		s.logger.Error("revoke integration connection", "connectionId", id, "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to revoke connection")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"connection": integrationDTOFromRevokeRow(revoked),
	})
}

func (s *Server) handleDeleteIntegration(w http.ResponseWriter, r *http.Request) {
	if p, ok := principalFromContext(r.Context()); ok && !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Only admins can delete integration connections")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Connection not found")
		return
	}

	ctx := r.Context()
	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to delete connection")
		return
	}

	deletedID, err := s.store.Queries.DeleteIntegrationConnection(ctx, sqlc.DeleteIntegrationConnectionParams{
		ID:             id,
		OrganizationID: orgID,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Connection not found")
		return
	}
	if err != nil {
		s.logger.Error("delete integration connection", "connectionId", id, "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to delete connection")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": deletedID})
}

func (s *Server) handleTestIntegration(w http.ResponseWriter, r *http.Request) {
	if p, ok := principalFromContext(r.Context()); ok && !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Only admins can test integration connections")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Connection not found")
		return
	}

	ctx := r.Context()
	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to test connection")
		return
	}

	conn, err := s.store.Queries.GetIntegrationConnectionByIDAndOrg(ctx, sqlc.GetIntegrationConnectionByIDAndOrgParams{
		ID:             id,
		OrganizationID: orgID,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Connection not found")
		return
	}
	if err != nil {
		s.logger.Error("get integration connection", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to test connection")
		return
	}

	if conn.Status == sqlc.IntegrationStatusRevoked || conn.CredentialsEncrypted == "" {
		writeError(w, http.StatusBadRequest, "Connection has been revoked; rotate credentials before testing")
		return
	}
	if s.secrets == nil || !s.secrets.Configured() {
		writeError(w, http.StatusServiceUnavailable, "ENCRYPTION_KEY is not configured on the server")
		return
	}

	plainJSON, err := s.secrets.Decrypt(conn.CredentialsEncrypted)
	if err != nil {
		s.logger.Error("decrypt integration credentials", "connectionId", id, "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to decrypt stored credentials")
		return
	}
	var creds integrationCredentialsPayload
	if err := json.Unmarshal([]byte(plainJSON), &creds); err != nil {
		s.logger.Error("parse integration credentials", "connectionId", id, "error", err)
		writeError(w, http.StatusInternalServerError, "Stored credentials are malformed")
		return
	}

	now := time.Now().UTC()
	identity, probeErr := s.probeIntegration(ctx, conn.Provider, conn.BaseUrl, creds)

	status := sqlc.IntegrationStatusActive
	var errMsg *string
	if probeErr != nil {
		status = sqlc.IntegrationStatusError
		sanitized := sanitizeIntegrationProbeError(probeErr)
		errMsg = &sanitized
		s.logger.Warn("integration connection test failed",
			"connectionId", conn.ID,
			"provider", conn.Provider,
			"baseUrl", conn.BaseUrl,
			"diagnostic", sanitized,
		)
	}

	updated, err := s.store.Queries.RecordIntegrationConnectionTestResult(ctx, sqlc.RecordIntegrationConnectionTestResultParams{
		ID:                   conn.ID,
		OrganizationID:       orgID,
		CredentialsEncrypted: conn.CredentialsEncrypted,
		Status:               status,
		LastTestedAt:         &now,
		LastError:            errMsg,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusConflict, "Connection was changed, revoked or removed while it was being tested; reload and try again")
		return
	}
	if err != nil {
		s.logger.Error("record integration test result", "connectionId", conn.ID, "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to record connection test result")
		return
	}

	resp := map[string]any{
		"ok":         probeErr == nil,
		"connection": integrationDTOFromTestRow(updated),
	}
	if identity != "" {
		resp["identity"] = identity
	}
	if errMsg != nil {
		resp["error"] = *errMsg
	}
	writeJSON(w, http.StatusOK, resp)
}

type probeStatusError struct {
	statusCode int
	provider   sqlc.IntegrationProvider
}

func (e probeStatusError) Error() string {
	return fmt.Sprintf("%s returned HTTP %d", e.provider, e.statusCode)
}

func sanitizeIntegrationProbeError(err error) string {
	if errors.Is(err, safenet.ErrPrivateTargetBlocked) {
		return "Host resolves to a private or internal network address not approved in INTEGRATION_ALLOWED_HOSTS"
	}
	if errors.Is(err, safenet.ErrHTTPSRequired) {
		return "Integration URL must use https://"
	}
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var certInvalid x509.CertificateInvalidError
	if errors.As(err, &unknownAuth) || errors.As(err, &hostErr) || errors.As(err, &certInvalid) {
		return "TLS certificate verification failed; check the HTTPS certificate or configure INTEGRATION_CA_CERT_FILE"
	}
	var statusErr probeStatusError
	if errors.As(err, &statusErr) {
		switch statusErr.statusCode {
		case http.StatusUnauthorized:
			return "Authentication failed: token is invalid or expired"
		case http.StatusForbidden:
			return "Access denied: credential lacks the required read permissions"
		case http.StatusNotFound:
			return "Endpoint not found: verify the instance base URL"
		case http.StatusTooManyRequests:
			return "Provider rate limit reached; try again shortly"
		default:
			if statusErr.statusCode >= 500 {
				return fmt.Sprintf("Provider returned server error (HTTP %d)", statusErr.statusCode)
			}
			return fmt.Sprintf("Unexpected provider response (HTTP %d)", statusErr.statusCode)
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "Connection timed out before the provider responded"
	}
	return "Could not reach the provider endpoint"
}

func (s *Server) probeIntegration(
	ctx context.Context,
	provider sqlc.IntegrationProvider,
	baseURL string,
	creds integrationCredentialsPayload,
) (string, error) {
	// Disable redirects so credentials are never forwarded to another host.
	client := safenet.NewHTTPClient(s.integrationNetOpts, false)

	switch provider {
	case sqlc.IntegrationProviderLinear:
		endpoint := strings.TrimRight(baseURL, "/") + "/graphql"
		reqBody := `{"query":"query WardenConnectionTest { viewer { id name email } }"}`
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(reqBody))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", creds.APIKey)

		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		if resp.StatusCode != http.StatusOK {
			return "", probeStatusError{statusCode: resp.StatusCode, provider: provider}
		}
		var parsed struct {
			Data struct {
				Viewer struct {
					ID    string `json:"id"`
					Name  string `json:"name"`
					Email string `json:"email"`
				} `json:"viewer"`
			} `json:"data"`
			Errors []struct {
				Message string `json:"message"`
			} `json:"errors"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil || len(parsed.Errors) > 0 || parsed.Data.Viewer.ID == "" {
			return "", probeStatusError{statusCode: http.StatusUnauthorized, provider: provider}
		}
		if parsed.Data.Viewer.Email != "" {
			return parsed.Data.Viewer.Email, nil
		}
		if parsed.Data.Viewer.Name != "" {
			return parsed.Data.Viewer.Name, nil
		}
		return parsed.Data.Viewer.ID, nil

	case sqlc.IntegrationProviderJira:
		endpoint := strings.TrimRight(baseURL, "/") + "/rest/api/3/myself"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return "", err
		}
		basic := base64.StdEncoding.EncodeToString([]byte(creds.Email + ":" + creds.APIToken))
		req.Header.Set("Authorization", "Basic "+basic)
		req.Header.Set("Accept", "application/json")

		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		if resp.StatusCode != http.StatusOK {
			return "", probeStatusError{statusCode: resp.StatusCode, provider: provider}
		}
		var parsed struct {
			AccountID    string `json:"accountId"`
			DisplayName  string `json:"displayName"`
			EmailAddress string `json:"emailAddress"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil || (parsed.AccountID == "" && parsed.EmailAddress == "" && parsed.DisplayName == "") {
			return "", errors.New("unexpected Jira response payload")
		}
		if parsed.EmailAddress != "" {
			return parsed.EmailAddress, nil
		}
		if parsed.DisplayName != "" {
			return parsed.DisplayName, nil
		}
		return parsed.AccountID, nil

	case sqlc.IntegrationProviderGitlab:
		endpoint := strings.TrimRight(baseURL, "/") + "/api/v4/user"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("PRIVATE-TOKEN", creds.APIKey)
		req.Header.Set("Accept", "application/json")

		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		if resp.StatusCode != http.StatusOK {
			return "", probeStatusError{statusCode: resp.StatusCode, provider: provider}
		}
		var parsed struct {
			ID       int64  `json:"id"`
			Username string `json:"username"`
			Email    string `json:"email"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil || (parsed.ID == 0 && parsed.Username == "") {
			return "", errors.New("unexpected GitLab response payload")
		}
		if parsed.Username != "" {
			return parsed.Username, nil
		}
		return parsed.Email, nil

	default:
		return "", errors.New("unsupported provider")
	}
}
