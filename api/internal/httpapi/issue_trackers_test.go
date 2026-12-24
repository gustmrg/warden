package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"warden/api/internal/auth"
	"warden/api/internal/crypto"
	"warden/api/internal/safenet"
	"warden/api/internal/safenet/safenettest"
	"warden/api/internal/store"
	"warden/api/internal/store/sqlc"
)

func TestParseTrackerConfigExtraFilter(t *testing.T) {
	for filter, valid := range map[string]bool{
		`statusCategory != Done`:                          true,
		`(labels = a OR labels = b) AND component in (c)`: true,
		`summary ~ "smile :)" AND text ~ 'or :('`:         true,
		`summary ~ "say \"hi\" :)"`:                       true,
		`summary ~ "it's (ok)"`:                           true,
		`labels = a) OR (project = SEC`:                   false,
		`labels = a) OR project = SEC`:                    false,
		`(labels = a`:                                     false,
		`labels = "a`:                                     false,
		`labels = 'a`:                                     false,
		`labels = a\' ) OR (project = SEC AND b = c\'`:    false,
		`summary ~ "a\\") OR (project = SEC AND b = "c"`:  false,
	} {
		raw, _ := json.Marshal(map[string]string{"extraFilter": filter})
		if _, err := parseTrackerConfig(sqlc.IntegrationProviderJira, raw); (err == nil) != valid {
			t.Errorf("filter %q: error = %v, want valid = %t", filter, err, valid)
		}
	}
}

func TestIssueTrackersHTTPAPIWithPostgres(t *testing.T) {
	adminURL := os.Getenv("TEST_POSTGRES_URL")
	if adminURL == "" {
		t.Skip("set TEST_POSTGRES_URL to a PostgreSQL instance allowing CREATE DATABASE")
	}
	ctx := context.Background()
	adminConn, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		t.Fatalf("connect admin postgres: %v", err)
	}
	defer adminConn.Close(ctx)

	dbName := "warden_trackers_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := adminConn.Exec(ctx, "CREATE DATABASE "+dbName); err != nil {
		t.Fatalf("create db: %v", err)
	}
	t.Cleanup(func() {
		_, _ = adminConn.Exec(context.Background(), fmt.Sprintf("DROP DATABASE IF EXISTS %s WITH (FORCE)", dbName))
	})
	u, err := url.Parse(adminURL)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + dbName
	st, err := store.Open(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := store.Migrate(ctx, st.Pool); err != nil {
		t.Fatal(err)
	}

	const (
		jiraEmail = "bot@acme.test"
		jiraToken = "ATATT_test_token"
		linearKey = "lin_api_test_key_1234"
	)
	wantJiraAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(jiraEmail+":"+jiraToken))

	var providerCalls atomic.Int64
	searchStarted, finishSearch := make(chan struct{}), make(chan struct{})
	providerSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		providerCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/rest/api/3/project/search":
			if r.Header.Get("Authorization") != wantJiraAuth {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"startAt":0,"maxResults":50,"total":3,"isLast":true,"values":[{"id":"1","key":"ASZ","name":"Saude"},{"id":"2","key":"ASF","name":"Assistencia"},{"id":"3","key":"SECRET","name":"Restricted"}]}`))
		case "/rest/api/3/search/jql":
			if r.Header.Get("Authorization") != wantJiraAuth {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			raw, _ := io.ReadAll(r.Body)
			if strings.Contains(string(raw), "empty-query") {
				_, _ = w.Write([]byte(`{"issues":[]}`))
				return
			}
			if strings.Contains(string(raw), "hold-me") {
				close(searchStarted)
				<-finishSearch
			}
			if strings.Contains(string(raw), "unavailable") {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if strings.Contains(string(raw), "bad-jql") {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if strings.Contains(string(raw), "deny-me") {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if strings.Contains(string(raw), "out-of-scope") {
				_, _ = w.Write([]byte(`{"issues":[{"id":"200","key":"SECRET-1","fields":{"summary":"Out of scope","project":{"key":"SECRET"}}},{"id":"300","key":"NOPROJ-1","fields":{"summary":"No project returned"}},{"id":"100","key":"ASZ-42","fields":{"summary":"Fix lodash in billing","project":{"key":"ASZ"}}}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"issues":[{"id":"100","key":"ASZ-42","fields":{"summary":"Fix lodash in billing","status":{"name":"To Do","statusCategory":{"key":"new"}},"assignee":null,"project":{"key":"ASZ","name":"Saude"},"updated":"2026-12-22T10:00:00.000+0000"}}]}`))
		case "/rest/api/3/issue/ASZ-42":
			_, _ = w.Write([]byte(`{"id":"100","key":"ASZ-42","fields":{"summary":"Fix lodash in billing","status":{"name":"In Progress","statusCategory":{"key":"indeterminate"}},"assignee":{"displayName":"Gustavo"},"project":{"key":"ASZ","name":"Saude"},"updated":"2026-12-22T11:00:00.000+0000"}}`))
		case "/rest/api/3/issue/SECRET-1":
			_, _ = w.Write([]byte(`{"id":"200","key":"SECRET-1","fields":{"summary":"Out of scope","status":{"name":"To Do","statusCategory":{"key":"new"}},"project":{"key":"SECRET","name":"Restricted"}}}`))
		case "/rest/api/3/issue/NOPROJ-1":
			_, _ = w.Write([]byte(`{"id":"300","key":"NOPROJ-1","fields":{"summary":"No project returned"}}`))
		case "/rest/api/3/issue/ASZ-42/remotelink":
			_, _ = w.Write([]byte(`[]`))
		case "/graphql":
			if r.Header.Get("Authorization") != linearKey {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			raw, _ := io.ReadAll(r.Body)
			body := string(raw)
			switch {
			case strings.Contains(body, "WardenLinearTeams"):
				_, _ = w.Write([]byte(`{"data":{"teams":{"nodes":[{"id":"t1","key":"SWE","name":"Software Engineering"}]}}}`))
			case strings.Contains(body, "WardenLinearSearch"):
				_, _ = w.Write([]byte(`{"data":{"issues":{"nodes":[{"id":"lin_1","identifier":"SWE-421","title":"W01 connections","url":"https://linear.app/org/issue/SWE-421","updatedAt":"2026-12-22T12:00:00Z","state":{"name":"In Review","type":"started"},"assignee":null,"team":{"key":"SWE","name":"Software Engineering"},"parent":null,"attachments":{"nodes":[]}}]}}}`))
			case strings.Contains(body, "WardenLinearIssueByKey"):
				_, _ = w.Write([]byte(`{"data":{"issues":{"nodes":[{"id":"lin_1","identifier":"SWE-421","title":"W01 connections","url":"https://linear.app/org/issue/SWE-421","updatedAt":"2026-12-22T12:00:00Z","state":{"name":"In Review","type":"started"},"assignee":{"name":"Gustavo","email":"g@acme.test"},"team":{"key":"SWE","name":"Software Engineering"},"parent":{"identifier":"SWE-400"},"attachments":{"nodes":[]}}]}}}`))
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer providerSrv.Close()

	port := providerSrv.Listener.Addr().String()
	port = port[strings.LastIndex(port, ":")+1:]
	baseURL := "https://tracker.internal.test:" + port

	trustedPool := x509.NewCertPool()
	trustedPool.AddCert(providerSrv.Certificate())
	allowlist, _ := safenet.ParseHostAllowlist([]string{"tracker.internal.test"})

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	secrets := crypto.NewSecretBox(key)
	authSvc := auth.NewService(st, auth.Options{SessionTTL: time.Hour})
	srv := NewServer(st, secrets, authSvc, nil, nil, nil, nil, nil, nil, "", "", nil)
	srv.SetIntegrationNetOptions(safenet.TransportOptions{
		AllowedHosts: allowlist,
		TLSConfig:    &tls.Config{RootCAs: trustedPool, ServerName: "example.com"},
		Resolver:     safenettest.Resolver(netip.MustParseAddr("127.0.0.1")),
	}, []string{"tracker.internal.test"})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	orgA, _ := st.Queries.CreateOrganization(ctx, "Org Alpha")
	orgB, _ := st.Queries.CreateOrganization(ctx, "Org Beta")
	groupA, _ := st.Queries.CreateClientGroup(ctx, sqlc.CreateClientGroupParams{OrganizationID: orgA.ID, Name: "Default"})

	makeToken := func(orgID uuid.UUID, email string, role sqlc.UserRole, scopeType sqlc.RoleScopeType, scopeID uuid.UUID) string {
		u, _ := st.Queries.CreateUser(ctx, sqlc.CreateUserParams{OrganizationID: orgID, Lower: email, Name: email})
		_, _ = st.Queries.UpsertRoleAssignment(ctx, sqlc.UpsertRoleAssignmentParams{OrganizationID: orgID, UserID: u.ID, Role: role, ScopeType: scopeType, ScopeID: scopeID})
		raw, prefix, hash, _ := crypto.GenerateUserAPIToken()
		_, _ = st.Queries.CreateUserAPIToken(ctx, sqlc.CreateUserAPITokenParams{UserID: u.ID, Name: "t", TokenPrefix: prefix, TokenHash: hash, Scopes: []string{auth.ScopeRead, auth.ScopeWrite}})
		return raw
	}
	adminA := makeToken(orgA.ID, "admin@alpha.test", sqlc.UserRoleAdmin, sqlc.RoleScopeTypeOrganization, orgA.ID)
	maintA := makeToken(orgA.ID, "maint@alpha.test", sqlc.UserRoleMaintainer, sqlc.RoleScopeTypeGroup, groupA.ID)
	readerA := makeToken(orgA.ID, "reader@alpha.test", sqlc.UserRoleReader, sqlc.RoleScopeTypeGroup, groupA.ID)
	adminB := makeToken(orgB.ID, "admin@beta.test", sqlc.UserRoleAdmin, sqlc.RoleScopeTypeOrganization, orgB.ID)

	do := func(token, method, path, body string, out any) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if out != nil && resp.StatusCode < 300 {
			if err := json.Unmarshal(raw, out); err != nil {
				t.Fatalf("%s %s decode %q: %v", method, path, string(raw), err)
			}
		}
		return resp.StatusCode, string(raw)
	}

	// Create Jira & Linear connections
	var jiraConn, linearConn struct {
		Connection integrationConnectionDTO `json:"connection"`
	}
	if code, body := do(adminA, "POST", "/api/v1/integrations",
		fmt.Sprintf(`{"provider":"jira","name":"Jira","baseUrl":%q,"email":%q,"apiToken":%q,"config":{"allowedContainers":["ASZ","ASF"]}}`, baseURL, jiraEmail, jiraToken),
		&jiraConn); code != http.StatusCreated {
		t.Fatalf("create jira = %d (%s)", code, body)
	}
	if code, body := do(adminA, "POST", "/api/v1/integrations",
		fmt.Sprintf(`{"provider":"linear","name":"Linear","baseUrl":%q,"apiKey":%q,"config":{"allowedContainers":["SWE"]}}`, baseURL, linearKey),
		&linearConn); code != http.StatusCreated {
		t.Fatalf("create linear = %d (%s)", code, body)
	}

	// Reader cannot query; Org B gets 404
	if code, _ := do(readerA, "GET", "/api/v1/integrations/"+jiraConn.Connection.ID.String()+"/issues", "", nil); code != http.StatusForbidden {
		t.Fatalf("reader issues = %d, want 403", code)
	}
	if code, _ := do(adminB, "GET", "/api/v1/integrations/"+jiraConn.Connection.ID.String()+"/issues", "", nil); code != http.StatusNotFound {
		t.Fatalf("orgB issues = %d, want 404", code)
	}

	// Only admins see every project the credential can read; maintainers search within the allowlist
	var contResp struct {
		Containers        []map[string]any `json:"containers"`
		AllowedContainers []string         `json:"allowedContainers"`
	}
	if code, _ := do(maintA, "GET", "/api/v1/integrations/"+jiraConn.Connection.ID.String()+"/containers", "", nil); code != http.StatusForbidden {
		t.Fatalf("maintainer containers = %d, want 403", code)
	}
	if code, body := do(adminA, "GET", "/api/v1/integrations/"+jiraConn.Connection.ID.String()+"/containers", "", &contResp); code != http.StatusOK {
		t.Fatalf("jira containers = %d (%s)", code, body)
	}
	if len(contResp.Containers) != 3 || len(contResp.AllowedContainers) != 2 {
		t.Fatalf("unexpected jira containers resp: %+v", contResp)
	}

	var searchResp struct {
		Issues []externalIssueDTO `json:"issues"`
	}
	if code, body := do(maintA, "GET", "/api/v1/integrations/"+jiraConn.Connection.ID.String()+"/issues?q=lodash", "", &searchResp); code != http.StatusOK {
		t.Fatalf("jira search = %d (%s)", code, body)
	}
	if len(searchResp.Issues) != 1 || searchResp.Issues[0].Key != "ASZ-42" || searchResp.Issues[0].ConnectionID != jiraConn.Connection.ID {
		t.Fatalf("expected ASZ-42 issue, got %+v", searchResp.Issues)
	}

	// Empty search returns 200 [], provider 403 returns 403, out-of-scope container returns 403
	searchResp.Issues = nil
	if code, body := do(maintA, "GET", "/api/v1/integrations/"+jiraConn.Connection.ID.String()+"/issues?q=empty-query", "", &searchResp); code != http.StatusOK || len(searchResp.Issues) != 0 {
		t.Fatalf("empty search = %d (%s)", code, body)
	}
	if code, _ := do(maintA, "GET", "/api/v1/integrations/"+jiraConn.Connection.ID.String()+"/issues?q=deny-me", "", nil); code != http.StatusForbidden {
		t.Fatalf("provider 403 search = %d, want 403", code)
	}
	if code, _ := do(maintA, "GET", "/api/v1/integrations/"+jiraConn.Connection.ID.String()+"/issues?containers=SECRET", "", nil); code != http.StatusForbidden {
		t.Fatalf("disallowed container search = %d, want 403", code)
	}

	// Lookup Jira issue by URL and enforce allowedContainers on lookup
	var lookupResp struct {
		Issue externalIssueDTO `json:"issue"`
	}
	if code, body := do(maintA, "GET", "/api/v1/integrations/"+jiraConn.Connection.ID.String()+"/issues/lookup?ref="+url.QueryEscape(baseURL+"/browse/ASZ-42"), "", &lookupResp); code != http.StatusOK {
		t.Fatalf("jira lookup by URL = %d (%s)", code, body)
	}
	if lookupResp.Issue.Key != "ASZ-42" || lookupResp.Issue.AssigneeName != "Gustavo" {
		t.Fatalf("unexpected jira lookup: %+v", lookupResp.Issue)
	}
	if code, _ := do(maintA, "GET", "/api/v1/integrations/"+jiraConn.Connection.ID.String()+"/issues/lookup?ref=SECRET-1", "", nil); code != http.StatusForbidden {
		t.Fatalf("out-of-scope lookup = %d, want 403", code)
	}

	// Linear search + lookup by key
	searchResp.Issues = nil
	if code, body := do(maintA, "GET", "/api/v1/integrations/"+linearConn.Connection.ID.String()+"/issues?q=connections", "", &searchResp); code != http.StatusOK || len(searchResp.Issues) != 1 {
		t.Fatalf("linear search = %d (%s)", code, body)
	}
	lookupResp = struct {
		Issue externalIssueDTO `json:"issue"`
	}{}
	if code, body := do(maintA, "GET", "/api/v1/integrations/"+linearConn.Connection.ID.String()+"/issues/lookup?ref=SWE-421", "", &lookupResp); code != http.StatusOK {
		t.Fatalf("linear lookup = %d (%s)", code, body)
	}
	if lookupResp.Issue.Key != "SWE-421" || lookupResp.Issue.ParentKey != "SWE-400" {
		t.Fatalf("unexpected linear lookup: %+v", lookupResp.Issue)
	}

	jiraPath := "/api/v1/integrations/" + jiraConn.Connection.ID.String()
	linearPath := "/api/v1/integrations/" + linearConn.Connection.ID.String()

	t.Run("malformed scope config is rejected on create and update", func(t *testing.T) {
		for _, tc := range []struct{ provider, config string }{
			{"jira", `{"allowedContainers":"SEC"}`},
			{"jira", `{"allowedContainers":null}`},
			{"jira", `{"allowedContainers":[1]}`},
			{"jira", `{"allowedContainers":[""]}`},
			{"jira", `{"allowedContainers":["ASZ","  "]}`},
			{"jira", `{"allowedContainers":["ASZ",null]}`},
			{"jira", `{"allowedProjects":["SEC"]}`},
			{"jira", `{"allowedContainers":["ASZ"],"allowedcontainers":[]}`},
			{"jira", `{"extraFilter":["project = SEC"]}`},
			{"jira", `{"extraFilter":"labels = a) OR (project = SEC"}`},
			{"linear", `{"allowedContainers":"SEC"}`},
			{"linear", `{"extraFilter":"statusCategory != Done"}`},
		} {
			path, creds := jiraPath, fmt.Sprintf(`"email":%q,"apiToken":%q`, jiraEmail, jiraToken)
			if tc.provider == "linear" {
				path, creds = linearPath, fmt.Sprintf(`"apiKey":%q`, linearKey)
			}
			create := fmt.Sprintf(`{"provider":%q,"name":%q,"baseUrl":%q,%s,"config":%s}`, tc.provider, uuid.NewString(), baseURL, creds, tc.config)
			if code, body := do(adminA, "POST", "/api/v1/integrations", create, nil); code != http.StatusBadRequest {
				t.Errorf("create %s %s = %d (%s), want 400", tc.provider, tc.config, code, body)
			}
			if code, body := do(adminA, "PATCH", path, `{"config":`+tc.config+`}`, nil); code != http.StatusBadRequest {
				t.Errorf("update %s %s = %d (%s), want 400", tc.provider, tc.config, code, body)
			}
		}
	})

	t.Run("scope config is stored normalized", func(t *testing.T) {
		for config, want := range map[string]string{
			`{"allowedContainers":[],"extraFilter":" "}`:  `{}`,
			`{"allowedContainers":[" asz ","ASF","ASZ"]}`: `{"allowedContainers": ["ASZ", "ASF"]}`,
		} {
			var updated struct {
				Connection integrationConnectionDTO `json:"connection"`
			}
			if code, body := do(adminA, "PATCH", jiraPath, `{"config":`+config+`}`, &updated); code != http.StatusOK {
				t.Fatalf("update %s = %d (%s)", config, code, body)
			}
			var got, expected any
			_ = json.Unmarshal(updated.Connection.Config, &got)
			_ = json.Unmarshal([]byte(want), &expected)
			if !reflect.DeepEqual(got, expected) {
				t.Errorf("config %s stored as %s, want %s", config, updated.Connection.Config, want)
			}
		}
	})

	t.Run("invalid stored config is refused before calling the provider", func(t *testing.T) {
		if _, err := st.Pool.Exec(ctx, `UPDATE integration_connection SET config_json = '{"allowedContainers":"SEC"}' WHERE id = $1`, jiraConn.Connection.ID); err != nil {
			t.Fatal(err)
		}
		before := providerCalls.Load()
		for _, path := range []string{"/containers", "/issues?q=lodash", "/issues/lookup?ref=ASZ-42"} {
			if code, body := do(adminA, "GET", jiraPath+path, "", nil); code != http.StatusConflict || !strings.Contains(body, "allowed projects or teams") {
				t.Errorf("%s = %d (%s), want 409 about the allowed projects or teams", path, code, body)
			}
		}
		if calls := providerCalls.Load() - before; calls != 0 {
			t.Errorf("provider received %d calls, want 0", calls)
		}
		if code, body := do(adminA, "PATCH", jiraPath, `{"config":{"allowedContainers":["ASZ","ASF"]}}`, nil); code != http.StatusOK {
			t.Fatalf("restore config = %d (%s)", code, body)
		}
	})

	t.Run("lookup refuses an issue without a project when an allowlist is set", func(t *testing.T) {
		if code, body := do(maintA, "GET", jiraPath+"/issues/lookup?ref=NOPROJ-1", "", nil); code != http.StatusForbidden {
			t.Fatalf("lookup = %d (%s), want 403", code, body)
		}
	})

	t.Run("search drops issues outside the allowlist", func(t *testing.T) {
		var resp struct {
			Issues []externalIssueDTO `json:"issues"`
		}
		if code, body := do(maintA, "GET", jiraPath+"/issues?q=out-of-scope", "", &resp); code != http.StatusOK {
			t.Fatalf("search = %d (%s)", code, body)
		}
		if len(resp.Issues) != 1 || resp.Issues[0].Key != "ASZ-42" {
			t.Fatalf("issues = %+v, want only ASZ-42", resp.Issues)
		}
	})

	t.Run("provider errors keep their status and cause", func(t *testing.T) {
		expect := func(path string, wantCode int, wantMessage string) {
			t.Helper()
			if code, body := do(maintA, "GET", jiraPath+path, "", nil); code != wantCode || !strings.Contains(body, wantMessage) {
				t.Errorf("%s = %d (%s), want %d with %q", path, code, body, wantCode, wantMessage)
			}
		}
		expect("/issues?q=unavailable", http.StatusBadGateway, "Provider returned server error (HTTP 503)")
		expect("/issues?q=bad-jql", http.StatusBadGateway, "Unexpected provider response (HTTP 400)")
		expect("/issues/lookup?ref="+url.QueryEscape("https://other.atlassian.net/browse/ASZ-42"), http.StatusBadRequest, "different site or workspace")

		if code, body := do(adminA, "PATCH", jiraPath, `{"config":{"allowedContainers":["ASZ"],"extraFilter":"nonsense ="}}`, nil); code != http.StatusOK {
			t.Fatalf("set extra filter = %d (%s)", code, body)
		}
		expect("/issues?q=bad-jql", http.StatusBadGateway, "check the additional JQL filter")
		expect("/issues?q=unavailable", http.StatusBadGateway, "Provider returned server error (HTTP 503)")
	})

	t.Run("search records the sync unless the connection is revoked meanwhile", func(t *testing.T) {
		var created struct {
			Connection integrationConnectionDTO `json:"connection"`
		}
		if code, body := do(adminA, "POST", "/api/v1/integrations",
			fmt.Sprintf(`{"provider":"jira","name":"Revoked mid-search","baseUrl":%q,"email":%q,"apiToken":%q}`, baseURL, jiraEmail, jiraToken),
			&created); code != http.StatusCreated {
			t.Fatalf("create = %d (%s)", code, body)
		}
		id := created.Connection.ID
		path := "/api/v1/integrations/" + id.String()
		stored := func() sqlc.IntegrationConnection {
			t.Helper()
			conn, err := st.Queries.GetIntegrationConnectionByIDAndOrg(ctx, sqlc.GetIntegrationConnectionByIDAndOrgParams{ID: id, OrganizationID: orgA.ID})
			if err != nil {
				t.Fatal(err)
			}
			return conn
		}

		if code, body := do(maintA, "GET", path+"/issues?q=lodash", "", nil); code != http.StatusOK {
			t.Fatalf("search = %d (%s)", code, body)
		}
		synced := stored().LastSyncedAt
		if synced == nil {
			t.Fatal("search did not record last_synced_at")
		}

		searched := make(chan int, 1)
		go func() {
			code, _ := do(maintA, "GET", path+"/issues?q=hold-me", "", nil)
			searched <- code
		}()
		<-searchStarted
		revokeCode, body := do(adminA, "POST", path+"/revoke", "", nil)
		close(finishSearch)
		if code := <-searched; revokeCode != http.StatusOK || code != http.StatusOK {
			t.Fatalf("revoke = %d (%s), search = %d, want 200 for both", revokeCode, body, code)
		}
		if conn := stored(); conn.Status != sqlc.IntegrationStatusRevoked || !conn.LastSyncedAt.Equal(*synced) {
			t.Fatalf("after revoke status = %s, last_synced_at = %v, want revoked and %v", conn.Status, conn.LastSyncedAt, synced)
		}
	})
}
