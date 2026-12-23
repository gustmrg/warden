package httpapi

import (
	"context"
	"encoding/json"
	"errors"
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

func parseTrackerConfig(raw []byte) trackerConnectionConfig {
	var cfg trackerConnectionConfig
	if len(raw) == 0 {
		return cfg
	}
	_ = json.Unmarshal(raw, &cfg)
	cleaned := make([]string, 0, len(cfg.AllowedContainers))
	for _, k := range cfg.AllowedContainers {
		if trimmed := strings.ToUpper(strings.TrimSpace(k)); trimmed != "" && !slices.Contains(cleaned, trimmed) {
			cleaned = append(cleaned, trimmed)
		}
	}
	cfg.AllowedContainers = cleaned
	cfg.ExtraFilter = strings.TrimSpace(cfg.ExtraFilter)
	return cfg
}

type externalIssueDTO struct {
	ID              *uuid.UUID                  `json:"id,omitempty"`
	ConnectionID    uuid.UUID                   `json:"connectionId"`
	Provider        sqlc.IntegrationProvider    `json:"provider"`
	ExternalID      string                      `json:"externalId"`
	Key             string                      `json:"key"`
	URL             string                      `json:"url"`
	Title           string                      `json:"title"`
	StatusName      string                      `json:"statusName"`
	StatusCategory  issuetracker.StatusCategory `json:"statusCategory"`
	AssigneeName    *string                     `json:"assigneeName,omitempty"`
	AssigneeEmail   *string                     `json:"assigneeEmail,omitempty"`
	ContainerKey    string                      `json:"containerKey,omitempty"`
	ContainerName   string                      `json:"containerName,omitempty"`
	ParentKey       *string                     `json:"parentKey,omitempty"`
	RemoteLinks     []issuetracker.RemoteLink   `json:"remoteLinks"`
	RemoteUpdatedAt *time.Time                  `json:"remoteUpdatedAt,omitempty"`
	SyncedAt        time.Time                   `json:"syncedAt"`
}

func nullableTrimmedString(raw string) *string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	return &trimmed
}

func (s *Server) openIssueTracker(
	ctx context.Context,
	w http.ResponseWriter,
	r *http.Request,
) (sqlc.IntegrationConnection, issuetracker.ReadProvider, bool) {
	if p, ok := principalFromContext(ctx); ok && !p.IsMaintainerSomewhere() {
		writeError(w, http.StatusForbidden, "No permission to query issue tracker connections")
		return sqlc.IntegrationConnection{}, nil, false
	}

	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Connection not found")
		return sqlc.IntegrationConnection{}, nil, false
	}

	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to load connection")
		return sqlc.IntegrationConnection{}, nil, false
	}

	conn, err := s.store.Queries.GetIntegrationConnectionByIDAndOrg(ctx, sqlc.GetIntegrationConnectionByIDAndOrgParams{
		ID:             id,
		OrganizationID: orgID,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Connection not found")
		return sqlc.IntegrationConnection{}, nil, false
	}
	if err != nil {
		s.logger.Error("get integration connection", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to load connection")
		return sqlc.IntegrationConnection{}, nil, false
	}

	if conn.Provider != sqlc.IntegrationProviderJira && conn.Provider != sqlc.IntegrationProviderLinear {
		writeError(w, http.StatusBadRequest, "Connection is not an issue tracker (expected jira or linear)")
		return sqlc.IntegrationConnection{}, nil, false
	}
	if conn.Status == sqlc.IntegrationStatusRevoked || conn.CredentialsEncrypted == "" {
		writeError(w, http.StatusBadRequest, "Connection has been revoked; rotate credentials before querying")
		return sqlc.IntegrationConnection{}, nil, false
	}
	if s.secrets == nil || !s.secrets.Configured() {
		writeError(w, http.StatusServiceUnavailable, "ENCRYPTION_KEY is not configured on the server")
		return sqlc.IntegrationConnection{}, nil, false
	}

	plainJSON, err := s.secrets.Decrypt(conn.CredentialsEncrypted)
	if err != nil {
		s.logger.Error("decrypt integration credentials", "connectionId", conn.ID, "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to decrypt stored credentials")
		return sqlc.IntegrationConnection{}, nil, false
	}
	var creds integrationCredentialsPayload
	if err := json.Unmarshal([]byte(plainJSON), &creds); err != nil {
		s.logger.Error("parse integration credentials", "connectionId", conn.ID, "error", err)
		writeError(w, http.StatusInternalServerError, "Stored credentials are malformed")
		return sqlc.IntegrationConnection{}, nil, false
	}

	var provider issuetracker.ReadProvider
	switch conn.Provider {
	case sqlc.IntegrationProviderJira:
		provider = jira.NewClient(conn.BaseUrl, creds.Email, creds.APIToken, s.integrationNetOpts)
	case sqlc.IntegrationProviderLinear:
		provider = linear.NewClient(conn.BaseUrl, creds.APIKey, s.integrationNetOpts)
	}
	return conn, provider, true
}

func (s *Server) writeTrackerProviderError(w http.ResponseWriter, conn sqlc.IntegrationConnection, err error) {
	switch {
	case errors.Is(err, issuetracker.ErrInvalidReference):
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

func (s *Server) cacheExternalIssue(
	ctx context.Context,
	conn sqlc.IntegrationConnection,
	issue issuetracker.ExternalIssue,
) externalIssueDTO {
	links := issue.RemoteLinks
	if links == nil {
		links = []issuetracker.RemoteLink{}
	}
	linksJSON, err := json.Marshal(links)
	if err != nil {
		linksJSON = []byte(`[]`)
	}

	assigneeName := nullableTrimmedString(issue.AssigneeName)
	assigneeEmail := nullableTrimmedString(issue.AssigneeEmail)
	parentKey := nullableTrimmedString(issue.ParentKey)

	dto := externalIssueDTO{
		ConnectionID:    conn.ID,
		Provider:        conn.Provider,
		ExternalID:      issue.ExternalID,
		Key:             issue.Key,
		URL:             issue.URL,
		Title:           issue.Title,
		StatusName:      issue.StatusName,
		StatusCategory:  issue.StatusCategory,
		AssigneeName:    assigneeName,
		AssigneeEmail:   assigneeEmail,
		ContainerKey:    issue.ContainerKey,
		ContainerName:   issue.ContainerName,
		ParentKey:       parentKey,
		RemoteLinks:     links,
		RemoteUpdatedAt: issue.RemoteUpdatedAt,
		SyncedAt:        time.Now().UTC(),
	}

	cached, err := s.store.Queries.UpsertExternalIssueCache(ctx, sqlc.UpsertExternalIssueCacheParams{
		OrganizationID:    conn.OrganizationID,
		ConnectionID:      conn.ID,
		Provider:          conn.Provider,
		ExternalID:        issue.ExternalID,
		ExternalKey:       issue.Key,
		Url:               issue.URL,
		Title:             issue.Title,
		StatusName:        issue.StatusName,
		StatusCategory:    string(issue.StatusCategory),
		AssigneeName:      assigneeName,
		AssigneeEmail:     assigneeEmail,
		ContainerKey:      issue.ContainerKey,
		ContainerName:     issue.ContainerName,
		ParentExternalKey: parentKey,
		RemoteLinksJson:   linksJSON,
		RemoteUpdatedAt:   issue.RemoteUpdatedAt,
	})
	if err != nil {
		s.logger.Warn("cache external issue failed", "connectionId", conn.ID, "key", issue.Key, "error", err)
		return dto
	}
	dto.ID = &cached.ID
	dto.SyncedAt = cached.SyncedAt
	return dto
}

func (s *Server) handleListIntegrationContainers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	conn, provider, ok := s.openIssueTracker(ctx, w, r)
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

	cfg := parseTrackerConfig(conn.ConfigJson)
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
	conn, provider, ok := s.openIssueTracker(ctx, w, r)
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

	cfg := parseTrackerConfig(conn.ConfigJson)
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
	if err != nil {
		s.writeTrackerProviderError(w, conn, err)
		return
	}

	dtos := make([]externalIssueDTO, 0, len(issues))
	for _, iss := range issues {
		dtos = append(dtos, s.cacheExternalIssue(ctx, conn, iss))
	}

	now := time.Now().UTC()
	_, _ = s.store.Queries.RecordIntegrationConnectionSyncResult(ctx, sqlc.RecordIntegrationConnectionSyncResultParams{
		ID:                   conn.ID,
		OrganizationID:       conn.OrganizationID,
		CredentialsEncrypted: conn.CredentialsEncrypted,
		Status:               sqlc.IntegrationStatusActive,
		LastSyncedAt:         &now,
	})

	allowedOut := cfg.AllowedContainers
	if allowedOut == nil {
		allowedOut = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"issues":            dtos,
		"allowedContainers": allowedOut,
	})
}

func (s *Server) handleLookupIntegrationIssue(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	conn, provider, ok := s.openIssueTracker(ctx, w, r)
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

	cfg := parseTrackerConfig(conn.ConfigJson)
	if len(cfg.AllowedContainers) > 0 && issue.ContainerKey != "" {
		if !slices.Contains(cfg.AllowedContainers, strings.ToUpper(strings.TrimSpace(issue.ContainerKey))) {
			writeError(w, http.StatusForbidden, "Issue belongs to a project or team outside this connection's allowed scope")
			return
		}
	}

	dto := s.cacheExternalIssue(ctx, conn, issue)
	writeJSON(w, http.StatusOK, map[string]any{"issue": dto})
}
