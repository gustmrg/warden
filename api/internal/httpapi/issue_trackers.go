package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"warden/api/internal/issuetracker"
	"warden/api/internal/jira"
	"warden/api/internal/linear"
	"warden/api/internal/store/sqlc"
)

type trackerConnectionConfig struct {
	AllowedContainers []string `json:"allowedContainers,omitempty"`
	ExtraFilter       string   `json:"extraFilter,omitempty"`
}

// parseTrackerConfig fails closed: an empty allowlist means "everything", so a config that is only
// partly understood must never be read as an unrestricted one.
func parseTrackerConfig(provider sqlc.IntegrationProvider, raw []byte) (trackerConnectionConfig, error) {
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return trackerConnectionConfig{}, errors.New("expected a JSON object")
	}
	for name, value := range fields {
		if name != "allowedContainers" && name != "extraFilter" {
			return trackerConnectionConfig{}, fmt.Errorf("unknown field %q; use allowedContainers or extraFilter", name)
		}
		if value == nil {
			return trackerConnectionConfig{}, fmt.Errorf("%s cannot be null", name)
		}
	}

	var cfg trackerConnectionConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return trackerConnectionConfig{}, errors.New("allowedContainers must be a list of project or team keys and extraFilter a text")
	}

	cleaned := make([]string, 0, len(cfg.AllowedContainers))
	for _, k := range cfg.AllowedContainers {
		key := strings.ToUpper(strings.TrimSpace(k))
		if key == "" {
			return trackerConnectionConfig{}, errors.New("allowedContainers cannot contain blank entries")
		}
		if !slices.Contains(cleaned, key) {
			cleaned = append(cleaned, key)
		}
	}
	cfg.AllowedContainers = cleaned
	cfg.ExtraFilter = strings.TrimSpace(cfg.ExtraFilter)
	if cfg.ExtraFilter != "" && provider != sqlc.IntegrationProviderJira {
		return trackerConnectionConfig{}, errors.New("extraFilter is only supported for Jira Cloud")
	}
	if !isBalancedJQL(cfg.ExtraFilter) {
		return trackerConnectionConfig{}, errors.New("the JQL filter has unbalanced parentheses or quotes")
	}
	return cfg, nil
}

// isBalancedJQL reports whether a filter stays inside the parentheses it is wrapped in. Otherwise
// "a = 1) OR (b = 2" would add an OR branch that skips the project and text conditions.
func isBalancedJQL(filter string) bool {
	depth := 0
	var quote rune
	escaped := false
	for _, r := range filter {
		switch {
		case escaped:
			escaped = false
		case r == '\\':
			escaped = true
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '"' || r == '\'':
			quote = r
		case r == '(':
			depth++
		case r == ')':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0 && quote == 0 && !escaped
}

// allows is the access check for issues returned by a provider. The search query also restricts
// containers, but it includes a filter written by an administrator and cannot be relied on alone.
func (c trackerConnectionConfig) allows(issue issuetracker.ExternalIssue) bool {
	return len(c.AllowedContainers) == 0 ||
		slices.Contains(c.AllowedContainers, strings.ToUpper(strings.TrimSpace(issue.ContainerKey)))
}

type externalIssueDTO struct {
	ConnectionID uuid.UUID                `json:"connectionId"`
	Provider     sqlc.IntegrationProvider `json:"provider"`
	issuetracker.ExternalIssue
}

func (s *Server) openIssueTracker(
	ctx context.Context,
	w http.ResponseWriter,
	r *http.Request,
) (sqlc.IntegrationConnection, trackerConnectionConfig, issuetracker.ReadProvider, bool) {
	if p, ok := principalFromContext(ctx); ok && !p.IsMaintainerSomewhere() {
		writeError(w, http.StatusForbidden, "No permission to query issue tracker connections")
		return sqlc.IntegrationConnection{}, trackerConnectionConfig{}, nil, false
	}

	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Connection not found")
		return sqlc.IntegrationConnection{}, trackerConnectionConfig{}, nil, false
	}

	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to load connection")
		return sqlc.IntegrationConnection{}, trackerConnectionConfig{}, nil, false
	}

	conn, err := s.store.Queries.GetIntegrationConnectionByIDAndOrg(ctx, sqlc.GetIntegrationConnectionByIDAndOrgParams{
		ID:             id,
		OrganizationID: orgID,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Connection not found")
		return sqlc.IntegrationConnection{}, trackerConnectionConfig{}, nil, false
	}
	if err != nil {
		s.logger.Error("get integration connection", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to load connection")
		return sqlc.IntegrationConnection{}, trackerConnectionConfig{}, nil, false
	}

	if conn.Provider != sqlc.IntegrationProviderJira && conn.Provider != sqlc.IntegrationProviderLinear {
		writeError(w, http.StatusBadRequest, "Connection is not an issue tracker (expected jira or linear)")
		return sqlc.IntegrationConnection{}, trackerConnectionConfig{}, nil, false
	}
	if conn.Status == sqlc.IntegrationStatusRevoked || conn.CredentialsEncrypted == "" {
		writeError(w, http.StatusBadRequest, "Connection has been revoked; rotate credentials before querying")
		return sqlc.IntegrationConnection{}, trackerConnectionConfig{}, nil, false
	}
	cfg, err := parseTrackerConfig(conn.Provider, conn.ConfigJson)
	if err != nil {
		s.logger.Warn("invalid issue tracker config", "connectionId", conn.ID, "error", err)
		writeError(w, http.StatusConflict, "This connection's allowed projects or teams, or its JQL filter, are misconfigured; an administrator must edit and save the connection before it can be queried")
		return sqlc.IntegrationConnection{}, trackerConnectionConfig{}, nil, false
	}
	if s.secrets == nil || !s.secrets.Configured() {
		writeError(w, http.StatusServiceUnavailable, "ENCRYPTION_KEY is not configured on the server")
		return sqlc.IntegrationConnection{}, trackerConnectionConfig{}, nil, false
	}

	plainJSON, err := s.secrets.Decrypt(conn.CredentialsEncrypted)
	if err != nil {
		s.logger.Error("decrypt integration credentials", "connectionId", conn.ID, "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to decrypt stored credentials")
		return sqlc.IntegrationConnection{}, trackerConnectionConfig{}, nil, false
	}
	var creds integrationCredentialsPayload
	if err := json.Unmarshal([]byte(plainJSON), &creds); err != nil {
		s.logger.Error("parse integration credentials", "connectionId", conn.ID, "error", err)
		writeError(w, http.StatusInternalServerError, "Stored credentials are malformed")
		return sqlc.IntegrationConnection{}, trackerConnectionConfig{}, nil, false
	}

	var provider issuetracker.ReadProvider
	switch conn.Provider {
	case sqlc.IntegrationProviderJira:
		provider = jira.NewClient(conn.BaseUrl, creds.Email, creds.APIToken, s.integrationNetOpts)
	case sqlc.IntegrationProviderLinear:
		provider = linear.NewClient(conn.BaseUrl, creds.APIKey, s.integrationNetOpts)
	}
	return conn, cfg, provider, true
}

func (s *Server) writeTrackerProviderError(w http.ResponseWriter, conn sqlc.IntegrationConnection, err error) {
	switch {
	case errors.Is(err, issuetracker.ErrInvalidReference), errors.Is(err, issuetracker.ErrReferenceMismatch):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, issuetracker.ErrNotFound):
		writeError(w, http.StatusNotFound, "Issue not found in "+string(conn.Provider))
	case errors.Is(err, issuetracker.ErrForbidden):
		writeError(w, http.StatusForbidden, "Access denied by provider: credential lacks required read permissions")
	case errors.Is(err, issuetracker.ErrRateLimited):
		writeError(w, http.StatusTooManyRequests, "Provider rate limit reached; try again shortly")
	default:
		msg := sanitizeIntegrationProbeError(err)
		s.logger.Warn("issue tracker query failed",
			"connectionId", conn.ID,
			"provider", conn.Provider,
			"diagnostic", msg,
		)
		writeError(w, http.StatusBadGateway, msg)
	}
}

func (s *Server) handleListIntegrationContainers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if p, ok := principalFromContext(ctx); ok && !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Only admins can list the projects or teams available to a connection")
		return
	}
	conn, cfg, provider, ok := s.openIssueTracker(ctx, w, r)
	if !ok {
		return
	}

	containers, err := provider.ListContainers(ctx)
	if err != nil {
		s.writeTrackerProviderError(w, conn, err)
		return
	}
	if containers == nil {
		containers = []issuetracker.Container{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"containers":        containers,
		"allowedContainers": cfg.AllowedContainers,
	})
}

func resolveSearchContainers(allowed, requested []string) ([]string, bool) {
	if len(requested) == 0 {
		return allowed, true
	}
	if len(allowed) == 0 {
		return requested, true
	}
	filtered := make([]string, 0, len(requested))
	for _, k := range requested {
		upper := strings.ToUpper(strings.TrimSpace(k))
		if upper != "" && slices.Contains(allowed, upper) && !slices.Contains(filtered, upper) {
			filtered = append(filtered, upper)
		}
	}
	if len(filtered) == 0 {
		return nil, false
	}
	return filtered, true
}

func (s *Server) handleSearchIntegrationIssues(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	conn, cfg, provider, ok := s.openIssueTracker(ctx, w, r)
	if !ok {
		return
	}

	q := r.URL.Query()
	text := strings.TrimSpace(q.Get("q"))
	limit := 20
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		if parsed, err := strconv.Atoi(rawLimit); err == nil && parsed > 0 && parsed <= 50 {
			limit = parsed
		}
	}

	var requestedContainers []string
	if rawContainers := strings.TrimSpace(q.Get("containers")); rawContainers != "" {
		for _, part := range strings.Split(rawContainers, ",") {
			if trimmed := strings.ToUpper(strings.TrimSpace(part)); trimmed != "" {
				requestedContainers = append(requestedContainers, trimmed)
			}
		}
	}

	containers, allowed := resolveSearchContainers(cfg.AllowedContainers, requestedContainers)
	if !allowed {
		writeError(w, http.StatusForbidden, "Requested project or team is outside this connection's allowed scope")
		return
	}

	issues, err := provider.SearchIssues(ctx, issuetracker.SearchQuery{
		Text:        text,
		Containers:  containers,
		ExtraFilter: cfg.ExtraFilter,
		Limit:       limit,
	})
	var statusErr issuetracker.StatusError
	if cfg.ExtraFilter != "" && errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusBadRequest {
		s.logger.Warn("jira rejected a search with an extra filter", "connectionId", conn.ID)
		writeError(w, http.StatusBadGateway, "Jira rejected the search (HTTP 400); an administrator should check the additional JQL filter of this connection")
		return
	}
	if err != nil {
		s.writeTrackerProviderError(w, conn, err)
		return
	}

	dtos := make([]externalIssueDTO, 0, len(issues))
	for _, iss := range issues {
		if cfg.allows(iss) {
			dtos = append(dtos, externalIssueDTO{ConnectionID: conn.ID, Provider: conn.Provider, ExternalIssue: iss})
		}
	}
	if dropped := len(issues) - len(dtos); dropped > 0 {
		s.logger.Warn("dropped issues outside the allowed scope", "connectionId", conn.ID, "count", dropped)
	}

	now := time.Now().UTC()
	_, err = s.store.Queries.RecordIntegrationConnectionSyncResult(ctx, sqlc.RecordIntegrationConnectionSyncResultParams{
		ID:                   conn.ID,
		OrganizationID:       conn.OrganizationID,
		CredentialsEncrypted: conn.CredentialsEncrypted,
		Status:               sqlc.IntegrationStatusActive,
		LastSyncedAt:         &now,
	})
	// No row means the connection was revoked or changed during the search, so there is nothing to record.
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		s.logger.Error("record integration sync result", "connectionId", conn.ID, "error", err)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"issues":            dtos,
		"allowedContainers": cfg.AllowedContainers,
	})
}

func (s *Server) handleLookupIntegrationIssue(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	conn, cfg, provider, ok := s.openIssueTracker(ctx, w, r)
	if !ok {
		return
	}

	ref := strings.TrimSpace(r.URL.Query().Get("ref"))
	if ref == "" {
		writeError(w, http.StatusBadRequest, "Query parameter ref is required (issue key or URL)")
		return
	}

	issue, err := provider.GetIssueByRef(ctx, ref)
	if err != nil {
		s.writeTrackerProviderError(w, conn, err)
		return
	}

	if !cfg.allows(issue) {
		writeError(w, http.StatusForbidden, "Issue belongs to a project or team outside this connection's allowed scope")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"issue": externalIssueDTO{ConnectionID: conn.ID, Provider: conn.Provider, ExternalIssue: issue},
	})
}
