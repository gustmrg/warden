package linear

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"warden/api/internal/issuetracker"
	"warden/api/internal/safenet"
)

const (
	defaultBaseURL     = "https://api.linear.app"
	webHost            = "linear.app"
	defaultSearchLimit = 25
	maxSearchLimit     = 50
	maxResponseBytes   = 2 * 1024 * 1024
)

// Client is a strictly read-only Linear GraphQL client implementing issuetracker.ReadProvider.
type Client struct {
	endpoint   string
	apiKey     string
	httpClient *http.Client
}

var _ issuetracker.ReadProvider = (*Client)(nil)

// NewClient constructs a read-only Linear GraphQL client over safenet.
func NewClient(baseURL, apiKey string, netOpts safenet.TransportOptions) *Client {
	return NewClientWithHTTP(baseURL, apiKey, safenet.NewHTTPClient(netOpts, false))
}

// NewClientWithHTTP builds a Client with a caller-supplied http.Client (used in unit tests).
func NewClientWithHTTP(baseURL, apiKey string, httpClient *http.Client) *Client {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if trimmed == "" {
		trimmed = defaultBaseURL
	}
	endpoint := trimmed
	if !strings.HasSuffix(endpoint, "/graphql") {
		endpoint += "/graphql"
	}
	return &Client{
		endpoint:   endpoint,
		apiKey:     strings.TrimSpace(apiKey),
		httpClient: httpClient,
	}
}

func (c *Client) Provider() string { return "linear" }

type graphQLError struct {
	Message    string `json:"message"`
	Extensions struct {
		Code string `json:"code"`
	} `json:"extensions"`
}

func (c *Client) doGraphQL(ctx context.Context, query string, variables map[string]any, out any) error {
	payload, err := json.Marshal(map[string]any{
		"query":     query,
		"variables": variables,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", c.apiKey)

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
	case http.StatusUnauthorized:
		return issuetracker.ErrUnauthorized
	case http.StatusForbidden:
		return issuetracker.ErrForbidden
	case http.StatusTooManyRequests:
		return issuetracker.ErrRateLimited
	}

	var envelope struct {
		Data   json.RawMessage `json:"data"`
		Errors []graphQLError  `json:"errors"`
	}
	decodeErr := json.Unmarshal(raw, &envelope)
	// Linear reports rate limiting as HTTP 400 with a RATELIMITED GraphQL error, so the body is checked before the status.
	for _, e := range envelope.Errors {
		if err := classifyGraphQLError(e); err != nil {
			return err
		}
	}
	if resp.StatusCode != http.StatusOK {
		return issuetracker.StatusError{Provider: c.Provider(), StatusCode: resp.StatusCode}
	}
	if decodeErr != nil {
		return fmt.Errorf("decode linear response: %w", decodeErr)
	}
	if len(envelope.Errors) > 0 {
		return fmt.Errorf("linear query failed: %s", envelope.Errors[0].Message)
	}
	if len(envelope.Data) == 0 || string(envelope.Data) == "null" {
		return errors.New("linear returned empty data payload")
	}
	if out != nil {
		if err := json.Unmarshal(envelope.Data, out); err != nil {
			return fmt.Errorf("decode linear data: %w", err)
		}
	}
	return nil
}

// classifyGraphQLError returns nil when the error has no dedicated sentinel.
func classifyGraphQLError(e graphQLError) error {
	code := strings.ToUpper(strings.TrimSpace(e.Extensions.Code))
	msg := strings.ToLower(strings.TrimSpace(e.Message))
	switch {
	case code == "AUTHENTICATION_ERROR" || strings.Contains(msg, "authentication"):
		return issuetracker.ErrUnauthorized
	case code == "FORBIDDEN" || code == "NOT_AUTHORIZED" || strings.Contains(msg, "forbidden") || strings.Contains(msg, "permission"):
		return issuetracker.ErrForbidden
	case code == "RATELIMITED" || strings.Contains(msg, "rate limit"):
		return issuetracker.ErrRateLimited
	case code == "ENTITY_NOT_FOUND" || strings.Contains(msg, "not found"):
		return issuetracker.ErrNotFound
	default:
		return nil
	}
}

func (c *Client) TestConnection(ctx context.Context) (issuetracker.Identity, error) {
	var data struct {
		Viewer struct {
			ID    string `json:"id"`
			Name  string `json:"name"`
			Email string `json:"email"`
		} `json:"viewer"`
	}
	const q = `query WardenLinearViewer { viewer { id name email } }`
	if err := c.doGraphQL(ctx, q, nil, &data); err != nil {
		return issuetracker.Identity{}, err
	}
	if data.Viewer.ID == "" {
		return issuetracker.Identity{}, issuetracker.ErrUnauthorized
	}
	return issuetracker.Identity{
		ID:          data.Viewer.ID,
		DisplayName: data.Viewer.Name,
		Email:       data.Viewer.Email,
	}, nil
}

func (c *Client) ListContainers(ctx context.Context) ([]issuetracker.Container, error) {
	const q = `query WardenLinearTeams($after: String) {
		teams(first: 100, after: $after) {
			nodes { id key name }
			pageInfo { hasNextPage endCursor }
		}
	}`
	containers := make([]issuetracker.Container, 0)
	vars := map[string]any{}
	seenCursors := map[string]bool{"": true}
	for {
		var data struct {
			Teams struct {
				Nodes []struct {
					ID   string `json:"id"`
					Key  string `json:"key"`
					Name string `json:"name"`
				} `json:"nodes"`
				PageInfo struct {
					HasNextPage bool   `json:"hasNextPage"`
					EndCursor   string `json:"endCursor"`
				} `json:"pageInfo"`
			} `json:"teams"`
		}
		if err := c.doGraphQL(ctx, q, vars, &data); err != nil {
			return nil, err
		}
		for _, t := range data.Teams.Nodes {
			containers = append(containers, issuetracker.Container{
				ID:   t.ID,
				Key:  t.Key,
				Name: t.Name,
				Kind: "team",
			})
		}
		if !data.Teams.PageInfo.HasNextPage {
			return containers, nil
		}
		cursor := data.Teams.PageInfo.EndCursor
		if seenCursors[cursor] {
			return nil, errors.New("linear returned an empty or repeated page cursor")
		}
		seenCursors[cursor] = true
		vars["after"] = cursor
	}
}

type linearIssueNode struct {
	ID         string `json:"id"`
	Identifier string `json:"identifier"`
	Title      string `json:"title"`
	URL        string `json:"url"`
	UpdatedAt  string `json:"updatedAt"`
	State      *struct {
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"state"`
	Assignee *struct {
		Name  string `json:"name"`
		Email string `json:"email"`
	} `json:"assignee"`
	Team *struct {
		Key  string `json:"key"`
		Name string `json:"name"`
	} `json:"team"`
	Parent *struct {
		Identifier string `json:"identifier"`
	} `json:"parent"`
	Attachments *struct {
		Nodes []struct {
			Title string `json:"title"`
			URL   string `json:"url"`
		} `json:"nodes"`
	} `json:"attachments"`
}

const linearIssueSelection = `
	id
	identifier
	title
	url
	updatedAt
	state { name type }
	assignee { name email }
	team { key name }
	parent { identifier }
	attachments(first: 10) { nodes { title url } }
`

func mapLinearIssue(n linearIssueNode) issuetracker.ExternalIssue {
	var statusName string
	statusCat := issuetracker.StatusUnknown
	if n.State != nil {
		statusName = n.State.Name
		statusCat = mapLinearStateType(n.State.Type)
	}
	var assigneeName, assigneeEmail string
	if n.Assignee != nil {
		assigneeName = n.Assignee.Name
		assigneeEmail = n.Assignee.Email
	}
	var teamKey, teamName string
	if n.Team != nil {
		teamKey = n.Team.Key
		teamName = n.Team.Name
	}
	var parentKey string
	if n.Parent != nil {
		parentKey = n.Parent.Identifier
	}
	var links []issuetracker.RemoteLink
	if n.Attachments != nil {
		links = make([]issuetracker.RemoteLink, 0, len(n.Attachments.Nodes))
		for _, att := range n.Attachments.Nodes {
			if strings.TrimSpace(att.URL) != "" {
				links = append(links, issuetracker.RemoteLink{
					Title: att.Title,
					URL:   att.URL,
				})
			}
		}
	}
	var updatedAt *time.Time
	if n.UpdatedAt != "" {
		if t, err := time.Parse(time.RFC3339Nano, n.UpdatedAt); err == nil {
			u := t.UTC()
			updatedAt = &u
		} else if t, err := time.Parse(time.RFC3339, n.UpdatedAt); err == nil {
			u := t.UTC()
			updatedAt = &u
		}
	}
	return issuetracker.ExternalIssue{
		ExternalID:      n.ID,
		Key:             n.Identifier,
		URL:             n.URL,
		Title:           n.Title,
		StatusName:      statusName,
		StatusCategory:  statusCat,
		AssigneeName:    assigneeName,
		AssigneeEmail:   assigneeEmail,
		ContainerKey:    teamKey,
		ContainerName:   teamName,
		ParentKey:       parentKey,
		RemoteLinks:     links,
		RemoteUpdatedAt: updatedAt,
	}
}

func mapLinearStateType(stateType string) issuetracker.StatusCategory {
	switch strings.ToLower(strings.TrimSpace(stateType)) {
	case "triage", "backlog":
		return issuetracker.StatusBacklog
	case "unstarted":
		return issuetracker.StatusTodo
	case "started":
		return issuetracker.StatusInProgress
	case "completed":
		return issuetracker.StatusDone
	case "canceled":
		return issuetracker.StatusCanceled
	default:
		return issuetracker.StatusUnknown
	}
}

func splitIssueKey(key string) (teamKey string, number int, ok bool) {
	idx := strings.LastIndexByte(key, '-')
	if idx <= 0 || idx >= len(key)-1 {
		return "", 0, false
	}
	n, err := strconv.Atoi(key[idx+1:])
	if err != nil || n <= 0 {
		return "", 0, false
	}
	return key[:idx], n, true
}

type issueReference struct {
	teamKey string
	number  int
	url     *url.URL // nil for a bare key
}

// parseReference extracts the team and issue number from a bare key or URL. A URL is returned
// even with an error, and its workspace still has to be checked against the issue Linear returns.
func parseReference(raw string) (issueReference, error) {
	var ref issueReference
	if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
		ref.url = u
		if canonicalHost(u) != net.JoinHostPort(webHost, "") {
			return ref, issuetracker.ErrReferenceMismatch
		}
	}
	key, ok := issuetracker.ExtractIssueKey(raw)
	if !ok {
		return ref, issuetracker.ErrInvalidReference
	}
	teamKey, number, ok := splitIssueKey(key)
	if !ok {
		return ref, issuetracker.ErrInvalidReference
	}
	ref.teamKey, ref.number = teamKey, number
	return ref, nil
}

func canonicalHost(u *url.URL) string {
	port := u.Port()
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// checkWorkspace compares a pasted URL with the issue Linear returned. The API host is shared by
// every workspace, so the returned URL is the only place that names the connected one.
func (r issueReference) checkWorkspace(issue issuetracker.ExternalIssue) error {
	if r.url == nil {
		return nil
	}
	returned, err := url.Parse(issue.URL)
	if err != nil {
		return issuetracker.ErrReferenceMismatch
	}
	workspace := workspaceSlug(returned)
	if workspace == "" || !strings.EqualFold(workspace, workspaceSlug(r.url)) {
		return issuetracker.ErrReferenceMismatch
	}
	return nil
}

func workspaceSlug(u *url.URL) string {
	slug, _, _ := strings.Cut(strings.TrimPrefix(u.Path, "/"), "/")
	return slug
}

func (c *Client) SearchIssues(ctx context.Context, query issuetracker.SearchQuery) ([]issuetracker.ExternalIssue, error) {
	limit := query.Limit
	if limit <= 0 {
		limit = defaultSearchLimit
	}
	if limit > maxSearchLimit {
		limit = maxSearchLimit
	}

	ref, err := parseReference(query.Text)
	if ref.url != nil && err != nil {
		return nil, err
	}
	if err == nil {
		issues, err := c.searchFilter(ctx, buildSearchFilter(query, ref), limit)
		if err != nil {
			return nil, err
		}
		for _, issue := range issues {
			if err := ref.checkWorkspace(issue); err != nil {
				return nil, err
			}
		}
		if ref.url != nil || len(issues) > 0 {
			return issues, nil
		}
		// Package names such as "base-64" look like issue keys, so a miss is retried as text.
	}
	return c.searchFilter(ctx, buildSearchFilter(query, issueReference{}), limit)
}

// buildSearchFilter matches ref exactly when it is set, and query.Text otherwise.
func buildSearchFilter(query issuetracker.SearchQuery, ref issueReference) map[string]any {
	filter := make(map[string]any)
	keys := make([]string, 0, len(query.Containers))
	for _, k := range query.Containers {
		if trimmed := strings.ToUpper(strings.TrimSpace(k)); trimmed != "" {
			keys = append(keys, trimmed)
		}
	}
	if len(keys) > 0 {
		filter["team"] = map[string]any{"key": map[string]any{"in": keys}}
	}

	if ref.teamKey != "" {
		filter["number"] = map[string]any{"eq": ref.number}
		// A separate clause keeps the container allowlist in "team" in force.
		filter["and"] = []map[string]any{
			{"team": map[string]any{"key": map[string]any{"eqIgnoreCase": ref.teamKey}}},
		}
	} else if text := strings.TrimSpace(query.Text); text != "" {
		filter["or"] = []map[string]any{
			{"title": map[string]any{"containsIgnoreCase": text}},
			{"description": map[string]any{"containsIgnoreCase": text}},
		}
	}
	return filter
}

func (c *Client) searchFilter(ctx context.Context, filter map[string]any, limit int) ([]issuetracker.ExternalIssue, error) {
	const q = `query WardenLinearSearch($filter: IssueFilter, $first: Int!) {
		issues(filter: $filter, first: $first, orderBy: updatedAt) {
			nodes {` + linearIssueSelection + `}
		}
	}`
	vars := map[string]any{"first": limit}
	if len(filter) > 0 {
		vars["filter"] = filter
	}

	var data struct {
		Issues struct {
			Nodes []linearIssueNode `json:"nodes"`
		} `json:"issues"`
	}
	if err := c.doGraphQL(ctx, q, vars, &data); err != nil {
		return nil, err
	}
	out := make([]issuetracker.ExternalIssue, 0, len(data.Issues.Nodes))
	for _, n := range data.Issues.Nodes {
		out = append(out, mapLinearIssue(n))
	}
	return out, nil
}

func (c *Client) GetIssueByRef(ctx context.Context, keyOrURL string) (issuetracker.ExternalIssue, error) {
	ref, err := parseReference(keyOrURL)
	if err != nil {
		return issuetracker.ExternalIssue{}, err
	}

	const q = `query WardenLinearIssueByKey($teamKey: String!, $number: Float!) {
		issues(filter: { team: { key: { eqIgnoreCase: $teamKey } }, number: { eq: $number } }, first: 1) {
			nodes {` + linearIssueSelection + `}
		}
	}`
	var data struct {
		Issues struct {
			Nodes []linearIssueNode `json:"nodes"`
		} `json:"issues"`
	}
	if err := c.doGraphQL(ctx, q, map[string]any{"teamKey": ref.teamKey, "number": ref.number}, &data); err != nil {
		return issuetracker.ExternalIssue{}, err
	}
	if len(data.Issues.Nodes) == 0 {
		return issuetracker.ExternalIssue{}, issuetracker.ErrNotFound
	}
	issue := mapLinearIssue(data.Issues.Nodes[0])
	if err := ref.checkWorkspace(issue); err != nil {
		return issuetracker.ExternalIssue{}, err
	}
	return issue, nil
}
