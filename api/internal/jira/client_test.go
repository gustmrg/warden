package jira

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"warden/api/internal/issuetracker"
)

func TestJiraClientReadOnly(t *testing.T) {
	const (
		email = "bot@acme.test"
		token = "ATATT_secret_token"
	)
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(email+":"+token))

	var lastJQL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Enforce strictly read-only behavior: only GET and POST /rest/api/3/search/jql are permitted.
		if r.Method != http.MethodGet && !(r.Method == http.MethodPost && r.URL.Path == "/rest/api/3/search/jql") {
			t.Errorf("unexpected write/mutating request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") != wantAuth {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/rest/api/3/myself":
			_, _ = w.Write([]byte(`{"accountId":"acc_1","displayName":"Warden Bot","emailAddress":"bot@acme.test"}`))
		case "/rest/api/3/project/search":
			_, _ = w.Write([]byte(`{"startAt":0,"maxResults":50,"total":2,"isLast":true,"values":[{"id":"100","key":"ASF","name":"Assistencia"},{"id":"101","key":"ASZ","name":"Saude"}]}`))
		case "/rest/api/3/search/jql":
			raw, _ := io.ReadAll(r.Body)
			var req struct {
				JQL string `json:"jql"`
			}
			_ = json.Unmarshal(raw, &req)
			lastJQL = req.JQL
			if strings.Contains(req.JQL, "FORBIDDEN") {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if strings.Contains(req.JQL, "nothing-matches") {
				_, _ = w.Write([]byte(`{"issues":[]}`))
				return
			}
			_, _ = w.Write([]byte(`{
				"issues": [
					{
						"id": "10001",
						"key": "ASZ-42",
						"fields": {
							"summary": "Upgrade PHP 8.4 in vacina-2026",
							"status": {"name": "Ready for Dev", "statusCategory": {"key": "new"}},
							"assignee": null,
							"project": {"key": "ASZ", "name": "Saude"},
							"parent": {"key": "ASF-10"},
							"updated": "2026-12-20T14:30:00.000+0000"
						}
					}
				]
			}`))
		case "/rest/api/3/issue/ASZ-42":
			_, _ = w.Write([]byte(`{
				"id": "10001",
				"key": "ASZ-42",
				"fields": {
					"summary": "Upgrade PHP 8.4 in vacina-2026",
					"status": {"name": "In Progress", "statusCategory": {"key": "indeterminate"}},
					"assignee": {"displayName": "Gustavo", "emailAddress": "gustavo@acme.test"},
					"project": {"key": "ASZ", "name": "Saude"},
					"updated": "2026-12-21T10:00:00.000-0300"
				}
			}`))
		case "/rest/api/3/issue/ASZ-42/remotelink":
			_, _ = w.Write([]byte(`[{"object":{"url":"https://gitlab.internal/group/vacina-2026/-/merge_requests/12","title":"MR !12"}}]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := NewClientWithHTTP(srv.URL, email, token, srv.Client())
	ctx := context.Background()

	id, err := client.TestConnection(ctx)
	if err != nil || id.Email != email {
		t.Fatalf("TestConnection = (%+v, %v)", id, err)
	}

	containers, err := client.ListContainers(ctx)
	if err != nil || len(containers) != 2 || containers[0].Key != "ASF" || containers[1].Key != "ASZ" {
		t.Fatalf("ListContainers = (%+v, %v)", containers, err)
	}

	// Multi-project search (ASZ + ASF) with missing assignee
	issues, err := client.SearchIssues(ctx, issuetracker.SearchQuery{
		Text:       "vacina-2026",
		Containers: []string{"ASZ", "ASF"},
	})
	if err != nil {
		t.Fatalf("SearchIssues failed: %v", err)
	}
	if !strings.Contains(lastJQL, `project IN ("ASZ", "ASF")`) {
		t.Fatalf("expected multi-project JQL, got %q", lastJQL)
	}
	if len(issues) != 1 || issues[0].Key != "ASZ-42" || issues[0].AssigneeName != "" || issues[0].ParentKey != "ASF-10" {
		t.Fatalf("unexpected search result: %+v", issues)
	}
	if issues[0].RemoteLinks != nil {
		t.Fatalf("search RemoteLinks = %#v, want nil because search never fetches them", issues[0].RemoteLinks)
	}
	if issues[0].StatusCategory != issuetracker.StatusTodo || issues[0].RemoteUpdatedAt == nil {
		t.Fatalf("unexpected status/time: %+v", issues[0])
	}

	// Empty search vs 403 access denied must be cleanly distinct
	empty, err := client.SearchIssues(ctx, issuetracker.SearchQuery{Text: "nothing-matches"})
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty search = (%+v, %v), want empty slice and nil error", empty, err)
	}
	_, err = client.SearchIssues(ctx, issuetracker.SearchQuery{Containers: []string{"FORBIDDEN"}})
	if !errors.Is(err, issuetracker.ErrForbidden) {
		t.Fatalf("forbidden search err = %v, want ErrForbidden", err)
	}

	// Lookup by key and by full URL including remote links
	byURL, err := client.GetIssueByRef(ctx, srv.URL+"/browse/ASZ-42")
	if err != nil {
		t.Fatalf("GetIssueByRef(URL) failed: %v", err)
	}
	if byURL.Key != "ASZ-42" || byURL.AssigneeName != "Gustavo" || len(byURL.RemoteLinks) != 1 {
		t.Fatalf("unexpected issue lookup: %+v", byURL)
	}
	if _, err := client.GetIssueByRef(ctx, "ASZ-999"); !errors.Is(err, issuetracker.ErrNotFound) {
		t.Fatalf("missing key err = %v, want ErrNotFound", err)
	}
	if _, err := client.GetIssueByRef(ctx, "invalid ref"); !errors.Is(err, issuetracker.ErrInvalidReference) {
		t.Fatalf("invalid ref err = %v, want ErrInvalidReference", err)
	}

	// Expired/invalid credentials -> ErrUnauthorized
	badClient := NewClientWithHTTP(srv.URL, email, "wrong-token", srv.Client())
	if _, err := badClient.TestConnection(ctx); !errors.Is(err, issuetracker.ErrUnauthorized) {
		t.Fatalf("bad creds err = %v, want ErrUnauthorized", err)
	}
}

func newTestClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return NewClientWithHTTP(srv.URL, "bot@acme.test", "token", srv.Client())
}

func TestUnmappedStatusReturnsStatusError(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusServiceUnavailable} {
		client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
		})
		_, err := client.TestConnection(context.Background())
		var statusErr issuetracker.StatusError
		if !errors.As(err, &statusErr) || statusErr != (issuetracker.StatusError{Provider: "jira", StatusCode: status}) {
			t.Errorf("HTTP %d err = %#v, want StatusError", status, err)
		}
	}
}

func TestURLReferenceMustMatchConnectionHost(t *testing.T) {
	cases := []struct {
		name    string
		baseURL string
		ref     string
		wantErr error
	}{
		{"same host", "https://site-a.atlassian.net", "https://site-a.atlassian.net/browse/OPS-12", nil},
		{"host case differs", "https://site-a.atlassian.net", "https://Site-A.Atlassian.net/browse/OPS-12", nil},
		{"explicit default port", "https://site-a.atlassian.net", "https://site-a.atlassian.net:443/browse/OPS-12", nil},
		{"same custom port", "https://jira.test:8443", "https://jira.test:8443/browse/OPS-12", nil},
		{"other site", "https://site-a.atlassian.net", "https://site-b.atlassian.net/browse/OPS-12", issuetracker.ErrReferenceMismatch},
		{"other port", "https://jira.test:8443", "https://jira.test/browse/OPS-12", issuetracker.ErrReferenceMismatch},
		{"base host as userinfo", "https://site-a.atlassian.net", "https://site-a.atlassian.net@site-b.atlassian.net/browse/OPS-12", issuetracker.ErrReferenceMismatch},
		{"other site without key", "https://site-a.atlassian.net", "https://site-b.atlassian.net/projects/OPS", issuetracker.ErrReferenceMismatch},
		{"same host without key", "https://site-a.atlassian.net", "https://site-a.atlassian.net/projects/OPS", issuetracker.ErrInvalidReference},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = w.Write([]byte(`{}`))
			}))
			defer srv.Close()
			// Every host is routed to the stub, so a missing check shows up as a provider call.
			httpClient := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				r = r.Clone(r.Context())
				r.URL.Scheme, r.URL.Host = "http", srv.Listener.Addr().String()
				return http.DefaultTransport.RoundTrip(r)
			})}
			client := NewClientWithHTTP(tc.baseURL, "bot@acme.test", "token", httpClient)

			_, lookupErr := client.GetIssueByRef(context.Background(), tc.ref)
			lookupCalls := calls.Swap(0)
			_, searchErr := client.SearchIssues(context.Background(), issuetracker.SearchQuery{Text: tc.ref})
			searchCalls := calls.Load()

			if !errors.Is(lookupErr, tc.wantErr) || !errors.Is(searchErr, tc.wantErr) {
				t.Fatalf("lookup err = %v, search err = %v, want %v", lookupErr, searchErr, tc.wantErr)
			}
			if wantCalls := tc.wantErr == nil; (lookupCalls > 0) != wantCalls || (searchCalls > 0) != wantCalls {
				t.Fatalf("provider calls: lookup %d, search %d", lookupCalls, searchCalls)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSearchIssuesQueries(t *testing.T) {
	const (
		scope    = `project IN ("OPS") AND `
		filter   = ` AND (labels = security) ORDER BY updated DESC`
		keyJQL   = scope + `key = "BASE-64"` + filter
		textJQL  = scope + `(summary ~ "base-64" OR text ~ "base-64")` + filter
		noIssues = `{"issues":[]}`
		oneIssue = `{"issues":[{"id":"1","key":"OPS-1"}]}`
	)
	type reply struct {
		status int
		body   string
	}
	scoped := func(text string) issuetracker.SearchQuery {
		return issuetracker.SearchQuery{Text: text, Containers: []string{"OPS"}, ExtraFilter: "labels = security"}
	}
	cases := []struct {
		name       string
		query      issuetracker.SearchQuery
		urlPath    string
		replies    []reply
		wantJQL    []string
		wantIssues int
		wantErr    error
	}{
		{name: "key hit skips text", query: scoped("base-64"), replies: []reply{{200, oneIssue}}, wantJQL: []string{keyJQL}, wantIssues: 1},
		{name: "key without results falls back to text", query: scoped("base-64"), replies: []reply{{200, noIssues}, {200, oneIssue}}, wantJQL: []string{keyJQL, textJQL}, wantIssues: 1},
		{name: "rejected key falls back to text", query: scoped("base-64"), replies: []reply{{400, ""}, {200, oneIssue}}, wantJQL: []string{keyJQL, textJQL}, wantIssues: 1},
		{name: "fallback error is returned", query: scoped("base-64"), replies: []reply{{400, ""}, {400, ""}}, wantJQL: []string{keyJQL, textJQL}, wantErr: issuetracker.StatusError{Provider: "jira", StatusCode: 400}},
		{name: "forbidden does not fall back", query: scoped("base-64"), replies: []reply{{403, ""}}, wantJQL: []string{keyJQL}, wantErr: issuetracker.ErrForbidden},
		{name: "outage does not fall back", query: scoped("base-64"), replies: []reply{{503, ""}}, wantJQL: []string{keyJQL}, wantErr: issuetracker.StatusError{Provider: "jira", StatusCode: 503}},
		{name: "URL without results does not fall back", query: scoped(""), urlPath: "/browse/BASE-64", replies: []reply{{200, noIssues}}, wantJQL: []string{keyJQL}},
		{name: "rejected URL key does not fall back", query: scoped(""), urlPath: "/browse/BASE-64", replies: []reply{{400, ""}}, wantJQL: []string{keyJQL}, wantErr: issuetracker.StatusError{Provider: "jira", StatusCode: 400}},
		{name: "unrestricted search is bounded", query: issuetracker.SearchQuery{Text: " ", Containers: []string{" "}}, replies: []reply{{200, oneIssue}}, wantJQL: []string{"updated >= -90d ORDER BY updated DESC"}, wantIssues: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotJQL []string
			client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				var req struct {
					JQL string `json:"jql"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				gotJQL = append(gotJQL, req.JQL)
				if len(gotJQL) > len(tc.replies) {
					w.WriteHeader(http.StatusTeapot)
					return
				}
				next := tc.replies[len(gotJQL)-1]
				w.WriteHeader(next.status)
				_, _ = w.Write([]byte(next.body))
			})
			if tc.urlPath != "" {
				tc.query.Text = client.baseURL + tc.urlPath
			}
			issues, err := client.SearchIssues(context.Background(), tc.query)
			if !errors.Is(err, tc.wantErr) || len(issues) != tc.wantIssues {
				t.Fatalf("SearchIssues = (%d issues, %v), want (%d, %v)", len(issues), err, tc.wantIssues, tc.wantErr)
			}
			if !slices.Equal(gotJQL, tc.wantJQL) {
				t.Fatalf("JQL = %q, want %q", gotJQL, tc.wantJQL)
			}
		})
	}
}

func TestListContainersFollowsPagination(t *testing.T) {
	cases := []struct {
		name      string
		available int
		total     int
		wantCalls int
	}{
		{"beyond ten pages", 620, 620, 13},
		{"empty page before reported total", 100, 1000, 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				calls++
				startAt, _ := strconv.Atoi(r.URL.Query().Get("startAt"))
				values := []map[string]string{}
				for i := startAt; i < min(startAt+50, tc.available); i++ {
					values = append(values, map[string]string{"key": fmt.Sprintf("P%d", i)})
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"total": tc.total, "values": values})
			})
			containers, err := client.ListContainers(context.Background())
			if err != nil || len(containers) != tc.available || calls != tc.wantCalls {
				t.Fatalf("ListContainers = (%d containers, %v) in %d calls, want %d in %d", len(containers), err, calls, tc.available, tc.wantCalls)
			}
			if last := containers[len(containers)-1].Key; last != fmt.Sprintf("P%d", tc.available-1) {
				t.Fatalf("last container = %q", last)
			}
		})
	}
}

func TestRemoteLinksDistinguishNotFetchedFromNone(t *testing.T) {
	cases := []struct {
		name       string
		linkStatus int
		wantNil    bool
	}{
		{"fetched without links", http.StatusOK, false},
		{"request failed", http.StatusForbidden, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/remotelink") {
					w.WriteHeader(tc.linkStatus)
					_, _ = w.Write([]byte(`[]`))
					return
				}
				_, _ = w.Write([]byte(`{"id":"1","key":"OPS-1"}`))
			})
			issue, err := client.GetIssueByRef(context.Background(), "OPS-1")
			if err != nil || len(issue.RemoteLinks) != 0 || (issue.RemoteLinks == nil) != tc.wantNil {
				t.Fatalf("GetIssueByRef = (%#v, %v), want nil links: %v", issue.RemoteLinks, err, tc.wantNil)
			}
		})
	}
}
