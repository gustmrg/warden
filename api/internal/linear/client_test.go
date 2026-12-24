package linear

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"warden/api/internal/issuetracker"
)

func TestLinearClientReadOnly(t *testing.T) {
	const apiKey = "lin_api_test_secret"

	var lastVars map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/graphql" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") != apiKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		raw, _ := io.ReadAll(r.Body)
		var req struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			t.Fatalf("decode graphql req: %v", err)
		}
		if strings.Contains(strings.ToLower(req.Query), "mutation") {
			t.Errorf("unexpected GraphQL mutation in read-only client: %s", req.Query)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		lastVars = req.Variables

		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(req.Query, "WardenLinearViewer"):
			_, _ = w.Write([]byte(`{"data":{"viewer":{"id":"usr_1","name":"Gustavo","email":"dev@warden.test"}}}`))
		case strings.Contains(req.Query, "WardenLinearTeams"):
			_, _ = w.Write([]byte(`{"data":{"teams":{"nodes":[{"id":"t1","key":"SWE","name":"Software Engineering"},{"id":"t2","key":"SEC","name":"Security"}]}}}`))
		case strings.Contains(req.Query, "WardenLinearSearch"):
			filterJSON, _ := json.Marshal(req.Variables["filter"])
			fs := string(filterJSON)
			if strings.Contains(fs, "FORBIDDEN") {
				_, _ = w.Write([]byte(`{"errors":[{"message":"Forbidden","extensions":{"code":"FORBIDDEN"}}]}`))
				return
			}
			if strings.Contains(fs, "no-hits") {
				_, _ = w.Write([]byte(`{"data":{"issues":{"nodes":[]}}}`))
				return
			}
			_, _ = w.Write([]byte(`{"data":{"issues":{"nodes":[{
				"id":"iss_421",
				"identifier":"SWE-421",
				"title":"W01 · Criar conexões isoladas por organização",
				"url":"https://linear.app/gustavomrg/issue/SWE-421/w01",
				"updatedAt":"2026-12-22T18:00:00.000Z",
				"state":{"name":"In Review","type":"started"},
				"assignee":null,
				"team":{"key":"SWE","name":"Software Engineering"},
				"parent":{"identifier":"SWE-400"},
				"attachments":{"nodes":[{"title":"PR #93","url":"https://github.com/gustmrg/warden/pull/93"}]}
			}]}}}`))
		case strings.Contains(req.Query, "WardenLinearIssueByKey"):
			if num, _ := req.Variables["number"].(float64); num == 999 {
				_, _ = w.Write([]byte(`{"data":{"issues":{"nodes":[]}}}`))
				return
			}
			_, _ = w.Write([]byte(`{"data":{"issues":{"nodes":[{
				"id":"iss_421",
				"identifier":"SWE-421",
				"title":"W01 · Criar conexões isoladas por organização",
				"url":"https://linear.app/gustavomrg/issue/SWE-421/w01",
				"updatedAt":"2026-12-22T18:00:00.000Z",
				"state":{"name":"Done","type":"completed"},
				"assignee":{"name":"Gustavo","email":"dev@warden.test"},
				"team":{"key":"SWE","name":"Software Engineering"},
				"parent":null,
				"attachments":{"nodes":[]}
			}]}}}`))
		default:
			t.Fatalf("unexpected GraphQL query: %s", req.Query)
		}
	}))
	defer srv.Close()

	client := NewClientWithHTTP(srv.URL, apiKey, srv.Client())
	ctx := context.Background()

	id, err := client.TestConnection(ctx)
	if err != nil || id.Email != "dev@warden.test" {
		t.Fatalf("TestConnection = (%+v, %v)", id, err)
	}

	containers, err := client.ListContainers(ctx)
	if err != nil || len(containers) != 2 || containers[0].Key != "SWE" || containers[0].Kind != "team" {
		t.Fatalf("ListContainers = (%+v, %v)", containers, err)
	}

	// Search scoped to multiple teams with null assignee, parent key, and attachments
	issues, err := client.SearchIssues(ctx, issuetracker.SearchQuery{
		Text:       "conexões",
		Containers: []string{"SWE", "SEC"},
	})
	if err != nil {
		t.Fatalf("SearchIssues failed: %v", err)
	}
	if len(issues) != 1 || issues[0].Key != "SWE-421" || issues[0].AssigneeName != "" || issues[0].ParentKey != "SWE-400" {
		t.Fatalf("unexpected search results: %+v", issues)
	}
	if issues[0].StatusCategory != issuetracker.StatusInProgress || len(issues[0].RemoteLinks) != 1 {
		t.Fatalf("unexpected status/links: %+v", issues[0])
	}
	if lastVars["filter"] == nil {
		t.Fatal("expected team filter in GraphQL variables")
	}

	// Empty search vs FORBIDDEN GraphQL error
	empty, err := client.SearchIssues(ctx, issuetracker.SearchQuery{Text: "no-hits"})
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty search = (%+v, %v)", empty, err)
	}
	if _, err := client.SearchIssues(ctx, issuetracker.SearchQuery{Containers: []string{"FORBIDDEN"}}); !errors.Is(err, issuetracker.ErrForbidden) {
		t.Fatalf("forbidden err = %v, want ErrForbidden", err)
	}

	// Lookup by key and by Linear URL
	byURL, err := client.GetIssueByRef(ctx, "https://linear.app/gustavomrg/issue/SWE-421/w01")
	if err != nil || byURL.Key != "SWE-421" || byURL.StatusCategory != issuetracker.StatusDone || byURL.AssigneeName != "Gustavo" {
		t.Fatalf("GetIssueByRef(URL) = (%+v, %v)", byURL, err)
	}
	if _, err := client.GetIssueByRef(ctx, "SWE-999"); !errors.Is(err, issuetracker.ErrNotFound) {
		t.Fatalf("missing key err = %v, want ErrNotFound", err)
	}
	if _, err := client.GetIssueByRef(ctx, "not a ref"); !errors.Is(err, issuetracker.ErrInvalidReference) {
		t.Fatalf("invalid ref err = %v, want ErrInvalidReference", err)
	}

	// Invalid API key -> ErrUnauthorized
	badClient := NewClientWithHTTP(srv.URL, "bad-key", srv.Client())
	if _, err := badClient.TestConnection(ctx); !errors.Is(err, issuetracker.ErrUnauthorized) {
		t.Fatalf("bad key err = %v, want ErrUnauthorized", err)
	}
}

type graphQLRequest struct {
	Query     string         `json:"query"`
	Variables map[string]any `json:"variables"`
}

func newTestClient(t *testing.T, respond func(w http.ResponseWriter, req graphQLRequest)) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req graphQLRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode graphql req: %v", err)
		}
		if strings.Contains(strings.ToLower(req.Query), "mutation") {
			t.Errorf("unexpected GraphQL mutation in read-only client: %s", req.Query)
		}
		respond(w, req)
	}))
	t.Cleanup(srv.Close)
	return NewClientWithHTTP(srv.URL, "key", srv.Client())
}

func issuesResponse(nodes string) string {
	return `{"data":{"issues":{"nodes":[` + nodes + `]}}}`
}

func TestNonOKResponses(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"rate limited as HTTP 400", 400, `{"errors":[{"message":"Slow down","extensions":{"code":"RATELIMITED"}}]}`, issuetracker.ErrRateLimited},
		{"classified error after a generic one", 400, `{"errors":[{"message":"Oops"},{"message":"Slow down","extensions":{"code":"RATELIMITED"}}]}`, issuetracker.ErrRateLimited},
		{"generic GraphQL error", 400, `{"errors":[{"message":"Syntax error"}]}`, issuetracker.StatusError{Provider: "linear", StatusCode: 400}},
		{"no GraphQL body", 502, `<html>Bad gateway</html>`, issuetracker.StatusError{Provider: "linear", StatusCode: 502}},
		{"plain HTTP 429", 429, ``, issuetracker.ErrRateLimited},
		{"plain HTTP 403", 403, ``, issuetracker.ErrForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := newTestClient(t, func(w http.ResponseWriter, _ graphQLRequest) {
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			})
			if _, err := client.TestConnection(context.Background()); !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestListContainersFollowsEveryPage(t *testing.T) {
	pages := map[any]string{
		nil:  `{"nodes":[{"id":"t1","key":"SWE"}],"pageInfo":{"hasNextPage":true,"endCursor":"c1"}}`,
		"c1": `{"nodes":[{"id":"t2","key":"SEC"}],"pageInfo":{"hasNextPage":true,"endCursor":"c2"}}`,
		"c2": `{"nodes":[{"id":"t3","key":"OPS"}],"pageInfo":{"hasNextPage":false,"endCursor":"c3"}}`,
	}
	client := newTestClient(t, func(w http.ResponseWriter, req graphQLRequest) {
		_, _ = io.WriteString(w, `{"data":{"teams":`+pages[req.Variables["after"]]+`}}`)
	})
	containers, err := client.ListContainers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(containers))
	for _, c := range containers {
		keys = append(keys, c.Key)
	}
	if got := strings.Join(keys, ","); got != "SWE,SEC,OPS" {
		t.Fatalf("keys = %s, want SWE,SEC,OPS", got)
	}
}

func TestListContainersRejectsBrokenPagination(t *testing.T) {
	tests := []struct {
		name    string
		cursors []string
	}{
		{"empty cursor", []string{""}},
		{"repeated cursor", []string{"a"}},
		{"cursor cycle", []string{"a", "b"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			requests := 0
			client := newTestClient(t, func(w http.ResponseWriter, _ graphQLRequest) {
				cursor := tt.cursors[requests%len(tt.cursors)]
				requests++
				hasNext := requests < 10
				_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"teams": map[string]any{
					"nodes":    []any{map[string]any{"id": "t1", "key": "SWE"}},
					"pageInfo": map[string]any{"hasNextPage": hasNext, "endCursor": cursor},
				}}})
			})
			if _, err := client.ListContainers(context.Background()); err == nil {
				t.Fatal("err = nil, want an error instead of a partial list")
			}
			if want := len(tt.cursors) + 1; requests > want {
				t.Fatalf("requests = %d, want at most %d", requests, want)
			}
		})
	}
}

func TestIssueURLMustMatchWorkspace(t *testing.T) {
	const returned = "https://linear.app/gustavomrg/issue/OPS-12/title"
	tests := []struct {
		name        string
		ref         string
		returnedURL string
		want        error
		wantCalled  bool
	}{
		{"same workspace", "https://linear.app/gustavomrg/issue/OPS-12/title", returned, nil, true},
		{"case and default port ignored", "https://LINEAR.app:443/GustavoMRG/issue/ops-12", returned, nil, true},
		{"other workspace", "https://linear.app/other-workspace/issue/OPS-12/title", returned, issuetracker.ErrReferenceMismatch, true},
		{"returned URL missing", "https://linear.app/gustavomrg/issue/OPS-12", "", issuetracker.ErrReferenceMismatch, true},
		{"returned URL unparseable", "https://linear.app/gustavomrg/issue/OPS-12", "https://linear.app/%zz", issuetracker.ErrReferenceMismatch, true},
		{"no workspace on either side", "https://linear.app/?selectedIssue=OPS-12", "", issuetracker.ErrReferenceMismatch, true},
		{"other host", "https://linear.app.evil.test/gustavomrg/issue/OPS-12", returned, issuetracker.ErrReferenceMismatch, false},
		{"other port", "https://linear.app:8443/gustavomrg/issue/OPS-12", returned, issuetracker.ErrReferenceMismatch, false},
		{"no issue key", "https://linear.app/gustavomrg/settings", returned, issuetracker.ErrInvalidReference, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			called := false
			client := newTestClient(t, func(w http.ResponseWriter, _ graphQLRequest) {
				called = true
				_, _ = io.WriteString(w, issuesResponse(`{"identifier":"OPS-12","url":"`+tt.returnedURL+`"}`))
			})

			_, err := client.GetIssueByRef(context.Background(), tt.ref)
			if !errors.Is(err, tt.want) || called != tt.wantCalled {
				t.Errorf("GetIssueByRef err = %v, called = %v; want %v, %v", err, called, tt.want, tt.wantCalled)
			}

			called = false
			issues, err := client.SearchIssues(context.Background(), issuetracker.SearchQuery{Text: tt.ref})
			if !errors.Is(err, tt.want) || called != tt.wantCalled {
				t.Errorf("SearchIssues err = %v, called = %v; want %v, %v", err, called, tt.want, tt.wantCalled)
			}
			if tt.want != nil && len(issues) != 0 {
				t.Errorf("SearchIssues returned %+v with an error", issues)
			}
		})
	}
}

func TestSearchIssuesKeyLikeText(t *testing.T) {
	const (
		keyFilter  = `{"and":[{"team":{"key":{"eqIgnoreCase":"BASE"}}}],"number":{"eq":64},"team":{"key":{"in":["SWE","SEC"]}}}`
		textFilter = `{"or":[{"title":{"containsIgnoreCase":"base-64"}},{"description":{"containsIgnoreCase":"base-64"}}],"team":{"key":{"in":["SWE","SEC"]}}}`
		zeroFilter = `{"or":[{"title":{"containsIgnoreCase":"utf-0"}},{"description":{"containsIgnoreCase":"utf-0"}}],"team":{"key":{"in":["SWE","SEC"]}}}`
		hit        = `{"identifier":"SWE-1","url":"https://linear.app/gustavomrg/issue/SWE-1"}`
	)
	rateLimited := `{"errors":[{"message":"Slow down","extensions":{"code":"RATELIMITED"}}]}`
	tests := []struct {
		name        string
		text        string
		responses   []string
		wantFilters []string
		wantIssues  int
		wantErr     error
	}{
		{"key hit", "base-64", []string{issuesResponse(hit)}, []string{keyFilter}, 1, nil},
		{"key miss falls back to text", "base-64", []string{issuesResponse(""), issuesResponse(hit)}, []string{keyFilter, textFilter}, 1, nil},
		{"key error is returned", "base-64", []string{rateLimited}, []string{keyFilter}, 0, issuetracker.ErrRateLimited},
		{"impossible issue number is text", "utf-0", []string{issuesResponse(hit)}, []string{zeroFilter}, 1, nil},
		{"URL miss has no text fallback", "https://linear.app/gustavomrg/issue/BASE-64", []string{issuesResponse("")}, []string{keyFilter}, 0, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var filters []string
			client := newTestClient(t, func(w http.ResponseWriter, req graphQLRequest) {
				raw, _ := json.Marshal(req.Variables["filter"])
				filters = append(filters, string(raw))
				_, _ = io.WriteString(w, tt.responses[min(len(filters), len(tt.responses))-1])
			})
			issues, err := client.SearchIssues(context.Background(), issuetracker.SearchQuery{
				Text:       tt.text,
				Containers: []string{"swe", "SEC"},
			})
			if !errors.Is(err, tt.wantErr) || len(issues) != tt.wantIssues {
				t.Fatalf("SearchIssues = (%+v, %v), want %d issues and err %v", issues, err, tt.wantIssues, tt.wantErr)
			}
			if !slices.Equal(filters, tt.wantFilters) {
				t.Fatalf("filters = %s\nwant %s", filters, tt.wantFilters)
			}
		})
	}
}

func TestRemoteLinksDistinguishUnfetchedFromNone(t *testing.T) {
	for name, tt := range map[string]struct {
		node    string
		wantNil bool
	}{
		"attachments absent": {`{"identifier":"SWE-1"}`, true},
		"attachments empty":  {`{"identifier":"SWE-1","attachments":{"nodes":[]}}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			client := newTestClient(t, func(w http.ResponseWriter, _ graphQLRequest) {
				_, _ = io.WriteString(w, issuesResponse(tt.node))
			})
			issue, err := client.GetIssueByRef(context.Background(), "SWE-1")
			if err != nil {
				t.Fatal(err)
			}
			if len(issue.RemoteLinks) != 0 || (issue.RemoteLinks == nil) != tt.wantNil {
				t.Fatalf("RemoteLinks = %#v, want nil: %v", issue.RemoteLinks, tt.wantNil)
			}
		})
	}
}
