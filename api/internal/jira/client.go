package jira

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"warden/api/internal/issuetracker"
	"warden/api/internal/safenet"
)

const (
	defaultSearchLimit = 25
	maxSearchLimit     = 50
	maxResponseBytes   = 2 * 1024 * 1024
)

// Client is a strictly read-only Jira Cloud REST API v3 client implementing issuetracker.ReadProvider.
type Client struct {
	baseURL    string
	authHeader string
	httpClient *http.Client
}

var _ issuetracker.ReadProvider = (*Client)(nil)

// NewClient constructs a Jira Cloud read-only client using Email + API Token (Basic auth) over safenet.
func NewClient(baseURL, email, apiToken string, netOpts safenet.TransportOptions) *Client {
	return NewClientWithHTTP(baseURL, email, apiToken, safenet.NewHTTPClient(netOpts, false))
}

// NewClientWithHTTP builds a Client with a caller-supplied http.Client (used in unit tests).
func NewClientWithHTTP(baseURL, email, apiToken string, httpClient *http.Client) *Client {
	basic := base64.StdEncoding.EncodeToString([]byte(email + ":" + apiToken))
	return &Client{
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		authHeader: "Basic " + basic,
		httpClient: httpClient,
	}
}

func (c *Client) Provider() string { return "jira" }

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody any, out any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", c.authHeader)
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return err
	}

	switch resp.StatusCode {
	case http.StatusOK:
		if out == nil {
			return nil
		}
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode jira response: %w", err)
		}
		return nil
	case http.StatusUnauthorized:
		return issuetracker.ErrUnauthorized
	case http.StatusForbidden:
		return issuetracker.ErrForbidden
	case http.StatusNotFound:
		return issuetracker.ErrNotFound
	case http.StatusTooManyRequests:
		return issuetracker.ErrRateLimited
	default:
		return issuetracker.StatusError{Provider: c.Provider(), StatusCode: resp.StatusCode}
	}
}

func (c *Client) TestConnection(ctx context.Context) (issuetracker.Identity, error) {
	var parsed struct {
		AccountID    string `json:"accountId"`
		DisplayName  string `json:"displayName"`
		EmailAddress string `json:"emailAddress"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/rest/api/3/myself", nil, &parsed); err != nil {
		return issuetracker.Identity{}, err
	}
	if parsed.AccountID == "" && parsed.EmailAddress == "" && parsed.DisplayName == "" {
		return issuetracker.Identity{}, errors.New("unexpected Jira myself payload")
	}
	return issuetracker.Identity{
		ID:          parsed.AccountID,
		DisplayName: parsed.DisplayName,
		Email:       parsed.EmailAddress,
	}, nil
}

func (c *Client) ListContainers(ctx context.Context) ([]issuetracker.Container, error) {
	containers := make([]issuetracker.Container, 0)
	startAt := 0
	const pageSize = 50
	for page := 0; page < 10; page++ {
		var resp struct {
			StartAt    int  `json:"startAt"`
			MaxResults int  `json:"maxResults"`
			Total      int  `json:"total"`
			IsLast     bool `json:"isLast"`
			Values     []struct {
				ID   string `json:"id"`
				Key  string `json:"key"`
				Name string `json:"name"`
			} `json:"values"`
		}
		path := fmt.Sprintf("/rest/api/3/project/search?startAt=%d&maxResults=%d&orderBy=key", startAt, pageSize)
		if err := c.doJSON(ctx, http.MethodGet, path, nil, &resp); err != nil {
			return nil, err
		}
		for _, p := range resp.Values {
			containers = append(containers, issuetracker.Container{
				ID:   p.ID,
				Key:  p.Key,
				Name: p.Name,
				Kind: "project",
			})
		}
		if resp.IsLast || len(resp.Values) == 0 || startAt+len(resp.Values) >= resp.Total {
			break
		}
		startAt += len(resp.Values)
	}
	return containers, nil
}

type jiraIssuePayload struct {
	ID     string `json:"id"`
	Key    string `json:"key"`
	Fields struct {
		Summary string `json:"summary"`
		Status  struct {
			Name           string `json:"name"`
			StatusCategory struct {
				Key string `json:"key"`
			} `json:"statusCategory"`
		} `json:"status"`
		Assignee *struct {
			DisplayName  string `json:"displayName"`
			EmailAddress string `json:"emailAddress"`
		} `json:"assignee"`
		Project struct {
			Key  string `json:"key"`
			Name string `json:"name"`
		} `json:"project"`
		Parent *struct {
			Key string `json:"key"`
		} `json:"parent"`
		Updated string `json:"updated"`
	} `json:"fields"`
}

func (c *Client) mapIssue(raw jiraIssuePayload, remoteLinks []issuetracker.RemoteLink) issuetracker.ExternalIssue {
	if remoteLinks == nil {
		remoteLinks = []issuetracker.RemoteLink{}
	}
	var assigneeName, assigneeEmail string
	if raw.Fields.Assignee != nil {
		assigneeName = raw.Fields.Assignee.DisplayName
		assigneeEmail = raw.Fields.Assignee.EmailAddress
	}
	var parentKey string
	if raw.Fields.Parent != nil {
		parentKey = raw.Fields.Parent.Key
	}
	var updatedAt *time.Time
	if raw.Fields.Updated != "" {
		if t, err := parseJiraTime(raw.Fields.Updated); err == nil {
			updatedAt = &t
		}
	}
	return issuetracker.ExternalIssue{
		ExternalID:      raw.ID,
		Key:             raw.Key,
		URL:             c.baseURL + "/browse/" + url.PathEscape(raw.Key),
		Title:           raw.Fields.Summary,
		StatusName:      raw.Fields.Status.Name,
		StatusCategory:  mapJiraStatusCategory(raw.Fields.Status.StatusCategory.Key, raw.Fields.Status.Name),
		AssigneeName:    assigneeName,
		AssigneeEmail:   assigneeEmail,
		ContainerKey:    raw.Fields.Project.Key,
		ContainerName:   raw.Fields.Project.Name,
		ParentKey:       parentKey,
		RemoteLinks:     remoteLinks,
		RemoteUpdatedAt: updatedAt,
	}
}

func parseJiraTime(raw string) (time.Time, error) {
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.000-0700",
		"2006-01-02T15:04:05-0700",
	} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized Jira timestamp %q", raw)
}

func mapJiraStatusCategory(catKey, statusName string) issuetracker.StatusCategory {
	lowerName := strings.ToLower(strings.TrimSpace(statusName))
	if strings.Contains(lowerName, "cancel") || strings.Contains(lowerName, "won't") || strings.Contains(lowerName, "duplicate") {
		return issuetracker.StatusCanceled
	}
	switch strings.ToLower(strings.TrimSpace(catKey)) {
	case "new":
		if strings.Contains(lowerName, "backlog") {
			return issuetracker.StatusBacklog
		}
		return issuetracker.StatusTodo
	case "indeterminate":
		return issuetracker.StatusInProgress
	case "done":
		return issuetracker.StatusDone
	default:
		return issuetracker.StatusUnknown
	}
}

func escapeJQLString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}

// parseReference extracts the issue key from a bare key or URL. URLs must point at the
// connected site: another site can hold an unrelated issue with the same key.
func (c *Client) parseReference(raw string) (key string, isURL bool, err error) {
	u, parseErr := url.Parse(strings.TrimSpace(raw))
	isURL = parseErr == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
	if isURL {
		base, err := url.Parse(c.baseURL)
		if err != nil {
			return "", true, err
		}
		if canonicalHost(u) != canonicalHost(base) {
			return "", true, issuetracker.ErrReferenceMismatch
		}
	}
	key, ok := issuetracker.ExtractIssueKey(raw)
	if !ok {
		return "", isURL, issuetracker.ErrInvalidReference
	}
	return key, isURL, nil
}

func canonicalHost(u *url.URL) string {
	port := u.Port()
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// buildSearchJQL matches key exactly when it is set, and query.Text otherwise.
func buildSearchJQL(query issuetracker.SearchQuery, key string) string {
	clauses := make([]string, 0, 3)

	if len(query.Containers) > 0 {
		quoted := make([]string, 0, len(query.Containers))
		for _, k := range query.Containers {
			trimmed := strings.TrimSpace(k)
			if trimmed != "" {
				quoted = append(quoted, `"`+escapeJQLString(trimmed)+`"`)
			}
		}
		if len(quoted) > 0 {
			clauses = append(clauses, "project IN ("+strings.Join(quoted, ", ")+")")
		}
	}

	if key != "" {
		clauses = append(clauses, fmt.Sprintf(`key = "%s"`, escapeJQLString(key)))
	} else if text := strings.TrimSpace(query.Text); text != "" {
		escaped := escapeJQLString(text)
		clauses = append(clauses, fmt.Sprintf(`(summary ~ "%s" OR text ~ "%s")`, escaped, escaped))
	}

	if extra := strings.TrimSpace(query.ExtraFilter); extra != "" {
		clauses = append(clauses, "("+extra+")")
	}

	// Jira Cloud rejects JQL without any restriction with HTTP 400.
	if len(clauses) == 0 {
		clauses = append(clauses, "updated >= -90d")
	}
	return strings.Join(clauses, " AND ") + " ORDER BY updated DESC"
}

func (c *Client) SearchIssues(ctx context.Context, query issuetracker.SearchQuery) ([]issuetracker.ExternalIssue, error) {
	limit := query.Limit
	if limit <= 0 {
		limit = defaultSearchLimit
	}
	if limit > maxSearchLimit {
		limit = maxSearchLimit
	}

	key, isURL, err := c.parseReference(query.Text)
	if isURL && err != nil {
		return nil, err
	}
	if key != "" {
		issues, err := c.searchJQL(ctx, buildSearchJQL(query, key), limit)
		if isURL || !isKeyMiss(issues, err) {
			return issues, err
		}
		// Package names such as "base-64" look like issue keys, so a miss is retried as text.
	}
	return c.searchJQL(ctx, buildSearchJQL(query, ""), limit)
}

// isKeyMiss reports whether a key query matched nothing. Jira may answer HTTP 400 for a key that does not exist.
func isKeyMiss(issues []issuetracker.ExternalIssue, err error) bool {
	var statusErr issuetracker.StatusError
	if errors.As(err, &statusErr) {
		return statusErr.StatusCode == http.StatusBadRequest
	}
	return err == nil && len(issues) == 0
}

func (c *Client) searchJQL(ctx context.Context, jql string, limit int) ([]issuetracker.ExternalIssue, error) {
	payload := map[string]any{
		"jql":        jql,
		"maxResults": limit,
		"fields":     []string{"summary", "status", "assignee", "project", "parent", "updated"},
	}

	var resp struct {
		Issues []jiraIssuePayload `json:"issues"`
	}
	// /rest/api/3/search/jql is Jira Cloud's read-only search endpoint.
	if err := c.doJSON(ctx, http.MethodPost, "/rest/api/3/search/jql", payload, &resp); err != nil {
		return nil, err
	}

	results := make([]issuetracker.ExternalIssue, 0, len(resp.Issues))
	for _, raw := range resp.Issues {
		results = append(results, c.mapIssue(raw, nil))
	}
	return results, nil
}

func (c *Client) GetIssueByRef(ctx context.Context, keyOrURL string) (issuetracker.ExternalIssue, error) {
	key, _, err := c.parseReference(keyOrURL)
	if err != nil {
		return issuetracker.ExternalIssue{}, err
	}

	var raw jiraIssuePayload
	path := "/rest/api/3/issue/" + url.PathEscape(key) + "?fields=summary,status,assignee,project,parent,updated"
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &raw); err != nil {
		return issuetracker.ExternalIssue{}, err
	}

	links := c.fetchRemoteLinksBestEffort(ctx, key)
	return c.mapIssue(raw, links), nil
}

func (c *Client) fetchRemoteLinksBestEffort(ctx context.Context, key string) []issuetracker.RemoteLink {
	var rawLinks []struct {
		Object struct {
			URL   string `json:"url"`
			Title string `json:"title"`
		} `json:"object"`
	}
	path := "/rest/api/3/issue/" + url.PathEscape(key) + "/remotelink"
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &rawLinks); err != nil {
		return []issuetracker.RemoteLink{}
	}
	out := make([]issuetracker.RemoteLink, 0, len(rawLinks))
	for _, rl := range rawLinks {
		if strings.TrimSpace(rl.Object.URL) != "" {
			out = append(out, issuetracker.RemoteLink{
				Title: rl.Object.Title,
				URL:   rl.Object.URL,
			})
		}
	}
	return out
}
