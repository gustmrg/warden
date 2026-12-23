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
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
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

func TestIntegrationsHTTPAPIWithPostgres(t *testing.T) {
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

	dbName := "warden_integrations_" + strings.ReplaceAll(uuid.NewString(), "-", "")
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
		validLinearKey = "lin_api_supersecret_123456"
		expiredKey     = "lin_api_expired_999999"
		rotatedKey     = "lin_api_rotated_abcdef"
		validJiraEmail = "bot@alpha.test"
		validJiraToken = "ATATT3xFfGF0_secret_token"
	)

	// Stub HTTPS server emulating Linear GraphQL & Jira REST v3.
	providerSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/graphql":
			authHdr := r.Header.Get("Authorization")
			if authHdr == validLinearKey || authHdr == rotatedKey {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"data":{"viewer":{"id":"usr_1","name":"Gustavo","email":"dev@alpha.test"}}}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errors":[{"message":"Authentication required"}]}`))
		case "/rest/api/3/myself":
			wantBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte(validJiraEmail+":"+validJiraToken))
			if r.Header.Get("Authorization") == wantBasic {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"accountId":"acc_1","displayName":"Warden Bot","emailAddress":"bot@alpha.test"}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer providerSrv.Close()

	providerPort := providerSrv.Listener.Addr().String()
	providerPort = providerPort[strings.LastIndex(providerPort, ":")+1:]
	allowedBaseURL := "https://tracker.internal.test:" + providerPort
	blockedBaseURL := "https://blocked.internal.test:" + providerPort

	trustedPool := x509.NewCertPool()
	trustedPool.AddCert(providerSrv.Certificate())
	allowlist, err := safenet.ParseHostAllowlist([]string{"tracker.internal.test"})
	if err != nil {
		t.Fatal(err)
	}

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

	orgA, err := st.Queries.CreateOrganization(ctx, "Org Alpha")
	if err != nil {
		t.Fatal(err)
	}
	orgB, err := st.Queries.CreateOrganization(ctx, "Org Beta")
	if err != nil {
		t.Fatal(err)
	}

	makeToken := func(orgID uuid.UUID, email string, role sqlc.UserRole, scopeType sqlc.RoleScopeType, scopeID uuid.UUID) string {
		t.Helper()
		u, err := st.Queries.CreateUser(ctx, sqlc.CreateUserParams{
			OrganizationID: orgID,
			Lower:          email,
			Name:           email,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Queries.UpsertRoleAssignment(ctx, sqlc.UpsertRoleAssignmentParams{
			OrganizationID: orgID,
			UserID:         u.ID,
			Role:           role,
			ScopeType:      scopeType,
			ScopeID:        scopeID,
		}); err != nil {
			t.Fatal(err)
		}
		raw, prefix, hash, err := crypto.GenerateUserAPIToken()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Queries.CreateUserAPIToken(ctx, sqlc.CreateUserAPITokenParams{
			UserID:      u.ID,
			Name:        "api",
			TokenPrefix: prefix,
			TokenHash:   hash,
			Scopes:      []string{auth.ScopeRead, auth.ScopeWrite},
		}); err != nil {
			t.Fatal(err)
		}
		return raw
	}

	groupA, err := st.Queries.CreateClientGroup(ctx, sqlc.CreateClientGroupParams{
		OrganizationID: orgA.ID,
		Name:           "Default",
	})
	if err != nil {
		t.Fatal(err)
	}

	adminA := makeToken(orgA.ID, "admin@alpha.test", sqlc.UserRoleAdmin, sqlc.RoleScopeTypeOrganization, orgA.ID)
	maintA := makeToken(orgA.ID, "maint@alpha.test", sqlc.UserRoleMaintainer, sqlc.RoleScopeTypeGroup, groupA.ID)
	readerA := makeToken(orgA.ID, "reader@alpha.test", sqlc.UserRoleReader, sqlc.RoleScopeTypeGroup, groupA.ID)
	adminB := makeToken(orgB.ID, "admin@beta.test", sqlc.UserRoleAdmin, sqlc.RoleScopeTypeOrganization, orgB.ID)

	do := func(token, method, path, body string, out any) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		rawStr := string(raw)
		for _, secret := range []string{validLinearKey, expiredKey, rotatedKey, validJiraToken} {
			if strings.Contains(rawStr, secret) {
				t.Fatalf("%s %s leaked raw secret in response!", method, path)
			}
		}
		if out != nil && resp.StatusCode < 300 {
			if err := json.Unmarshal(raw, out); err != nil {
				t.Fatalf("%s %s decode %q: %v", method, path, rawStr, err)
			}
		}
		return resp.StatusCode, rawStr
	}

	// 1. RBAC checks
	if code, _ := do(readerA, "GET", "/api/v1/integrations", "", nil); code != http.StatusForbidden {
		t.Fatalf("reader list = %d, want 403", code)
	}
	if code, _ := do(maintA, "GET", "/api/v1/integrations", "", nil); code != http.StatusOK {
		t.Fatalf("maintainer list = %d, want 200", code)
	}
	if code, _ := do(maintA, "POST", "/api/v1/integrations", `{"provider":"linear","name":"L","apiKey":"lin_api_1234567890"}`, nil); code != http.StatusForbidden {
		t.Fatalf("maintainer create = %d, want 403", code)
	}

	// 2. Validation checks (writeEnabled on create, http://, oauth2)
	if code, _ := do(adminA, "POST", "/api/v1/integrations",
		fmt.Sprintf(`{"provider":"linear","name":"W","baseUrl":%q,"apiKey":%q,"writeEnabled":true}`, allowedBaseURL, validLinearKey), nil); code != http.StatusBadRequest {
		t.Fatalf("create with writeEnabled=true = %d, want 400", code)
	}
	if code, _ := do(adminA, "POST", "/api/v1/integrations",
		fmt.Sprintf(`{"provider":"jira","name":"BadHTTP","baseUrl":"http://acme.atlassian.net","email":%q,"apiToken":%q}`, validJiraEmail, validJiraToken), nil); code != http.StatusBadRequest {
		t.Fatalf("create with http:// = %d, want 400", code)
	}
	if code, _ := do(adminA, "POST", "/api/v1/integrations",
		`{"provider":"linear","authKind":"oauth2","name":"OAuth","apiKey":"abc"}`, nil); code != http.StatusBadRequest {
		t.Fatalf("create with oauth2 = %d, want 400", code)
	}

	// 3. Create Linear connection (expired token first), test -> error, rotate -> active, test -> ok
	var createdLinear struct {
		Connection integrationConnectionDTO `json:"connection"`
	}
	code, body := do(adminA, "POST", "/api/v1/integrations",
		fmt.Sprintf(`{"provider":"linear","name":"Linear Main","baseUrl":%q,"apiKey":%q}`, allowedBaseURL, expiredKey),
		&createdLinear)
	if code != http.StatusCreated {
		t.Fatalf("create linear = %d (%s)", code, body)
	}
	if createdLinear.Connection.WriteEnabled {
		t.Fatal("expected writeEnabled=false by default")
	}

	// Duplicate name in same org -> 409
	if code, _ := do(adminA, "POST", "/api/v1/integrations",
		fmt.Sprintf(`{"provider":"linear","name":"linear main","baseUrl":%q,"apiKey":%q}`, allowedBaseURL, validLinearKey), nil); code != http.StatusConflict {
		t.Fatalf("duplicate name in same org = %d, want 409", code)
	}

	var testResp struct {
		OK         bool                     `json:"ok"`
		Identity   string                   `json:"identity"`
		Error      string                   `json:"error"`
		Connection integrationConnectionDTO `json:"connection"`
	}
	if code, body := do(adminA, "POST", "/api/v1/integrations/"+createdLinear.Connection.ID.String()+"/test", "", &testResp); code != http.StatusOK {
		t.Fatalf("test expired linear = %d (%s)", code, body)
	}
	if testResp.OK || testResp.Connection.Status != sqlc.IntegrationStatusError || !strings.Contains(testResp.Error, "invalid or expired") {
		t.Fatalf("expected invalid/expired diagnostic, got %+v", testResp)
	}

	// Rotate to valid key and re-test
	if code, body := do(adminA, "POST", "/api/v1/integrations/"+createdLinear.Connection.ID.String()+"/rotate",
		fmt.Sprintf(`{"apiKey":%q}`, rotatedKey), nil); code != http.StatusOK {
		t.Fatalf("rotate linear = %d (%s)", code, body)
	}
	testResp = struct {
		OK         bool                     `json:"ok"`
		Identity   string                   `json:"identity"`
		Error      string                   `json:"error"`
		Connection integrationConnectionDTO `json:"connection"`
	}{}
	if code, body := do(adminA, "POST", "/api/v1/integrations/"+createdLinear.Connection.ID.String()+"/test", "", &testResp); code != http.StatusOK {
		t.Fatalf("test rotated linear = %d (%s)", code, body)
	}
	if !testResp.OK || testResp.Identity != "dev@alpha.test" || testResp.Connection.Status != sqlc.IntegrationStatusActive || testResp.Connection.LastError != nil {
		t.Fatalf("expected active linear connection after rotate, got %+v", testResp)
	}

	// 4. Create Jira connection & verify Basic Auth probe
	var createdJira struct {
		Connection integrationConnectionDTO `json:"connection"`
	}
	if code, body := do(adminA, "POST", "/api/v1/integrations",
		fmt.Sprintf(`{"provider":"jira","name":"Jira Cloud","baseUrl":%q,"email":%q,"apiToken":%q,"config":{"allowedContainers":["ASZ","ASF"]}}`, allowedBaseURL, validJiraEmail, validJiraToken),
		&createdJira); code != http.StatusCreated {
		t.Fatalf("create jira = %d (%s)", code, body)
	}
	testResp = struct {
		OK         bool                     `json:"ok"`
		Identity   string                   `json:"identity"`
		Error      string                   `json:"error"`
		Connection integrationConnectionDTO `json:"connection"`
	}{}
	if code, body := do(adminA, "POST", "/api/v1/integrations/"+createdJira.Connection.ID.String()+"/test", "", &testResp); code != http.StatusOK {
		t.Fatalf("test jira = %d (%s)", code, body)
	}
	if !testResp.OK || testResp.Identity != validJiraEmail {
		t.Fatalf("expected Jira probe to succeed with %s, got %+v", validJiraEmail, testResp)
	}

	// 5. Unauthorized private host blocked by SSRF during /test
	var blockedConn struct {
		Connection integrationConnectionDTO `json:"connection"`
	}
	if code, body := do(adminA, "POST", "/api/v1/integrations",
		fmt.Sprintf(`{"provider":"linear","name":"Internal Blocked","baseUrl":%q,"apiKey":%q}`, blockedBaseURL, validLinearKey),
		&blockedConn); code != http.StatusCreated {
		t.Fatalf("create blocked-host conn = %d (%s)", code, body)
	}
	testResp = struct {
		OK         bool                     `json:"ok"`
		Identity   string                   `json:"identity"`
		Error      string                   `json:"error"`
		Connection integrationConnectionDTO `json:"connection"`
	}{}
	if code, body := do(adminA, "POST", "/api/v1/integrations/"+blockedConn.Connection.ID.String()+"/test", "", &testResp); code != http.StatusOK {
		t.Fatalf("test blocked host = %d (%s)", code, body)
	}
	if testResp.OK || !strings.Contains(testResp.Error, "INTEGRATION_ALLOWED_HOSTS") {
		t.Fatalf("expected SSRF allowlist error, got %+v", testResp)
	}

	t.Run("gitlab test reports the provider status", func(t *testing.T) {
		var created struct {
			Connection integrationConnectionDTO `json:"connection"`
		}
		if code, body := do(adminA, "POST", "/api/v1/integrations",
			fmt.Sprintf(`{"provider":"gitlab","name":"GitLab","baseUrl":%q,"apiKey":"glpat-test-token"}`, allowedBaseURL), &created); code != http.StatusCreated {
			t.Fatalf("create gitlab = %d (%s)", code, body)
		}
		if code, body := do(adminA, "POST", "/api/v1/integrations/"+created.Connection.ID.String()+"/test", "", nil); code != http.StatusOK || !strings.Contains(body, "Endpoint not found") {
			t.Fatalf("test gitlab = %d (%s), want the endpoint not found message", code, body)
		}
	})

	// 6. Revoke disables writes, clears secret, blocks enabling writes & testing until rotated
	if code, body := do(adminA, "PATCH", "/api/v1/integrations/"+createdLinear.Connection.ID.String(), `{"writeEnabled":true}`, nil); code != http.StatusOK {
		t.Fatalf("enable writes on active connection = %d (%s)", code, body)
	}
	var revokedResp struct {
		Connection integrationConnectionDTO `json:"connection"`
	}
	if code, body := do(adminA, "POST", "/api/v1/integrations/"+createdLinear.Connection.ID.String()+"/revoke", "", &revokedResp); code != http.StatusOK {
		t.Fatalf("revoke = %d (%s)", code, body)
	}
	if revokedResp.Connection.Status != sqlc.IntegrationStatusRevoked || revokedResp.Connection.WriteEnabled || revokedResp.Connection.RevokedAt == nil {
		t.Fatalf("unexpected revoked dto: %+v", revokedResp.Connection)
	}
	if code, _ := do(adminA, "PATCH", "/api/v1/integrations/"+createdLinear.Connection.ID.String(), `{"writeEnabled":true}`, nil); code != http.StatusBadRequest {
		t.Fatalf("enable writes on revoked connection = %d, want 400", code)
	}
	if code, _ := do(adminA, "POST", "/api/v1/integrations/"+createdLinear.Connection.ID.String()+"/test", "", nil); code != http.StatusBadRequest {
		t.Fatalf("test revoked connection = %d, want 400", code)
	}

	// 7. Cross-org isolation: Org B can create same name and cannot access Org A's connections
	if code, body := do(adminB, "POST", "/api/v1/integrations",
		fmt.Sprintf(`{"provider":"linear","name":"Linear Main","baseUrl":%q,"apiKey":%q}`, allowedBaseURL, validLinearKey), nil); code != http.StatusCreated {
		t.Fatalf("orgB create same-name connection = %d (%s)", code, body)
	}
	for _, req := range []struct{ method, path, body string }{
		{"PATCH", "/api/v1/integrations/" + createdJira.Connection.ID.String(), `{"name":"stolen"}`},
		{"POST", "/api/v1/integrations/" + createdJira.Connection.ID.String() + "/test", ""},
		{"POST", "/api/v1/integrations/" + createdJira.Connection.ID.String() + "/rotate", `{"email":"x@y.z","apiToken":"tok_1234567890"}`},
		{"POST", "/api/v1/integrations/" + createdJira.Connection.ID.String() + "/revoke", ""},
		{"DELETE", "/api/v1/integrations/" + createdJira.Connection.ID.String(), ""},
	} {
		if code, _ := do(adminB, req.method, req.path, req.body, nil); code != http.StatusNotFound {
			t.Fatalf("orgB %s %s = %d, want 404", req.method, req.path, code)
		}
	}

	// 8. Delete in own org succeeds
	if code, body := do(adminA, "DELETE", "/api/v1/integrations/"+blockedConn.Connection.ID.String(), "", nil); code != http.StatusOK {
		t.Fatalf("delete own connection = %d (%s)", code, body)
	}

	newTracker := func(t *testing.T, onRequest func(r *http.Request)) string {
		t.Helper()
		tracker := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			onRequest(r)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"viewer":{"id":"usr_1"}}}`))
		}))
		t.Cleanup(tracker.Close)
		_, port, err := net.SplitHostPort(tracker.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return "https://tracker.internal.test:" + port
	}
	type connectionResponse struct {
		Connection integrationConnectionDTO `json:"connection"`
	}
	createLinear := func(t *testing.T, baseURL string) (uuid.UUID, string) {
		t.Helper()
		var created connectionResponse
		if code, body := do(adminA, "POST", "/api/v1/integrations",
			fmt.Sprintf(`{"provider":"linear","name":%q,"baseUrl":%q,"apiKey":%q}`, uuid.NewString(), baseURL, validLinearKey), &created); code != http.StatusCreated {
			t.Fatalf("create = %d (%s)", code, body)
		}
		return created.Connection.ID, "/api/v1/integrations/" + created.Connection.ID.String()
	}
	stored := func(t *testing.T, id uuid.UUID) sqlc.IntegrationConnection {
		t.Helper()
		conn, err := st.Queries.GetIntegrationConnectionByIDAndOrg(ctx, sqlc.GetIntegrationConnectionByIDAndOrgParams{
			ID:             id,
			OrganizationID: orgA.ID,
		})
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}

	t.Run("revoke during a test wins", func(t *testing.T) {
		var id uuid.UUID
		baseURL := newTracker(t, func(r *http.Request) {
			if _, err := st.Queries.RevokeIntegrationConnection(r.Context(), sqlc.RevokeIntegrationConnectionParams{
				ID:             id,
				OrganizationID: orgA.ID,
			}); err != nil {
				t.Errorf("revoke in flight: %v", err)
			}
		})
		var path string
		id, path = createLinear(t, baseURL)
		if code, body := do(adminA, "POST", path+"/test", "", nil); code != http.StatusConflict {
			t.Fatalf("test revoked in flight = %d (%s), want 409", code, body)
		}
		if conn := stored(t, id); conn.Status != sqlc.IntegrationStatusRevoked || conn.LastTestedAt != nil {
			t.Fatalf("status = %s, lastTestedAt = %v, want revoked and untested", conn.Status, conn.LastTestedAt)
		}
	})

	// The request reads the row first, then blocks on the lock held by the concurrent change.
	raceWith := func(t *testing.T, method, path, body string, change func(tx pgx.Tx) error) int {
		t.Helper()
		waitCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		tx, err := st.Pool.Begin(waitCtx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if err := change(tx); err != nil {
			t.Fatal(err)
		}
		status := make(chan int, 1)
		go func() {
			req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+adminA)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				status <- 0
				return
			}
			resp.Body.Close()
			status <- resp.StatusCode
		}()
		for blocked := false; !blocked; {
			if err := st.Pool.QueryRow(waitCtx, `SELECT EXISTS (
				SELECT 1 FROM pg_stat_activity
				WHERE datname = current_database() AND wait_event_type = 'Lock')`).Scan(&blocked); err != nil {
				t.Fatalf("wait for the request to block: %v", err)
			}
		}
		if err := tx.Commit(waitCtx); err != nil {
			t.Fatal(err)
		}
		return <-status
	}

	t.Run("stale rename does not restore the old host", func(t *testing.T) {
		id, path := createLinear(t, allowedBaseURL)
		code := raceWith(t, "PATCH", path, `{"name":"Renamed while moving"}`, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE integration_connection SET base_url = $2, credentials_encrypted = 'new' WHERE id = $1`, id, blockedBaseURL)
			return err
		})
		if conn := stored(t, id); code != http.StatusConflict || conn.BaseUrl != blockedBaseURL {
			t.Fatalf("stale rename = %d with base URL %s, want 409 and %s", code, conn.BaseUrl, blockedBaseURL)
		}
	})

	t.Run("stale rotate does not reach the new host", func(t *testing.T) {
		id, path := createLinear(t, allowedBaseURL)
		code := raceWith(t, "POST", path+"/rotate", fmt.Sprintf(`{"apiKey":%q}`, rotatedKey), func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE integration_connection SET base_url = $2, credentials_encrypted = 'new' WHERE id = $1`, id, blockedBaseURL)
			return err
		})
		if conn := stored(t, id); code != http.StatusConflict || conn.CredentialsEncrypted != "new" {
			t.Fatalf("stale rotate = %d, credential replaced = %v, want 409 and the new credential kept", code, conn.CredentialsEncrypted != "new")
		}
	})

	t.Run("stale update does not enable writes after a revoke", func(t *testing.T) {
		id, path := createLinear(t, allowedBaseURL)
		if _, err := st.Pool.Exec(ctx, `UPDATE integration_connection SET last_tested_at = now() WHERE id = $1`, id); err != nil {
			t.Fatal(err)
		}
		code := raceWith(t, "PATCH", path, `{"writeEnabled":true}`, func(tx pgx.Tx) error {
			_, err := st.Queries.WithTx(tx).RevokeIntegrationConnection(ctx, sqlc.RevokeIntegrationConnectionParams{
				ID:             id,
				OrganizationID: orgA.ID,
			})
			return err
		})
		if conn := stored(t, id); code != http.StatusConflict || conn.WriteEnabled {
			t.Fatalf("stale update = %d with writeEnabled=%v, want 409 and writes off", code, conn.WriteEnabled)
		}
	})

	t.Run("host change never sends the old credential", func(t *testing.T) {
		var newHostKeys []string
		oldHost := newTracker(t, func(*http.Request) {})
		newHost := newTracker(t, func(r *http.Request) {
			newHostKeys = append(newHostKeys, r.Header.Get("Authorization"))
		})
		id, path := createLinear(t, oldHost)
		probe := func() {
			t.Helper()
			if code, body := do(adminA, "POST", path+"/test", "", nil); code != http.StatusOK {
				t.Fatalf("test = %d (%s)", code, body)
			}
		}
		probe()
		if code, body := do(adminA, "PATCH", path, `{"writeEnabled":true}`, nil); code != http.StatusOK {
			t.Fatalf("enable writes = %d (%s)", code, body)
		}

		for name, body := range map[string]string{
			"no credentials":                    fmt.Sprintf(`{"baseUrl":%q}`, newHost),
			"credentials for another provider":  fmt.Sprintf(`{"baseUrl":%q,"email":%q,"apiToken":%q}`, newHost, validJiraEmail, validJiraToken),
			"writes enabled in the same change": fmt.Sprintf(`{"baseUrl":%q,"apiKey":%q,"writeEnabled":true}`, newHost, rotatedKey),
			"credentials without a host change": fmt.Sprintf(`{"baseUrl":%q,"apiKey":%q}`, oldHost+"/tracker", rotatedKey),
		} {
			if code, resp := do(adminA, "PATCH", path, body, nil); code != http.StatusBadRequest {
				t.Fatalf("%s = %d (%s), want 400", name, code, resp)
			}
		}
		probe()
		if len(newHostKeys) != 0 {
			t.Fatal("new host was contacted after rejected updates")
		}

		var pathOnly connectionResponse
		if code, body := do(adminA, "PATCH", path, fmt.Sprintf(`{"baseUrl":%q}`, oldHost+"/tracker"), &pathOnly); code != http.StatusOK {
			t.Fatalf("path change = %d (%s)", code, body)
		}
		if !pathOnly.Connection.WriteEnabled || pathOnly.Connection.LastTestedAt == nil {
			t.Fatalf("path change reset the connection: %+v", pathOnly.Connection)
		}

		srv.secrets = crypto.NewSecretBox(nil)
		code, body := do(adminA, "PATCH", path, fmt.Sprintf(`{"baseUrl":%q,"apiKey":%q}`, newHost, rotatedKey), nil)
		srv.secrets = secrets
		if code != http.StatusServiceUnavailable {
			t.Fatalf("host change without ENCRYPTION_KEY = %d (%s), want 503", code, body)
		}

		if _, err := st.Pool.Exec(ctx, `UPDATE integration_connection SET status = 'error', last_error = 'boom' WHERE id = $1`, id); err != nil {
			t.Fatal(err)
		}
		var moved connectionResponse
		if code, body := do(adminA, "PATCH", path, fmt.Sprintf(`{"baseUrl":%q,"apiKey":%q}`, newHost, rotatedKey), &moved); code != http.StatusOK {
			t.Fatalf("host change = %d (%s)", code, body)
		}
		if c := moved.Connection; c.BaseURL != newHost || c.Status != sqlc.IntegrationStatusActive || c.LastTestedAt != nil || c.LastError != nil || c.WriteEnabled {
			t.Fatalf("host change left stale state: %+v", c)
		}
		probe()
		if len(newHostKeys) != 1 || newHostKeys[0] != rotatedKey {
			t.Fatalf("new host received %d credentials, want only the new one", len(newHostKeys))
		}
	})

	t.Run("host change reactivates a revoked connection", func(t *testing.T) {
		path := "/api/v1/integrations/" + createdJira.Connection.ID.String()
		if code, body := do(adminA, "POST", path+"/revoke", "", nil); code != http.StatusOK {
			t.Fatalf("revoke = %d (%s)", code, body)
		}
		var moved connectionResponse
		if code, body := do(adminA, "PATCH", path,
			fmt.Sprintf(`{"baseUrl":%q,"email":%q,"apiToken":%q}`, blockedBaseURL, validJiraEmail, validJiraToken), &moved); code != http.StatusOK {
			t.Fatalf("host change = %d (%s)", code, body)
		}
		if c := moved.Connection; c.Status != sqlc.IntegrationStatusActive || c.RevokedAt != nil || c.LastTestedAt != nil || c.WriteEnabled {
			t.Fatalf("unexpected reactivated connection: %+v", c)
		}
	})

	t.Run("writes need a passing test", func(t *testing.T) {
		id, path := createLinear(t, allowedBaseURL)
		setStatus := func(status sqlc.IntegrationStatus) {
			t.Helper()
			if _, err := st.Pool.Exec(ctx, `UPDATE integration_connection SET status = $2, last_tested_at = now() WHERE id = $1`, id, status); err != nil {
				t.Fatal(err)
			}
		}
		patch := func(step, body string, want int) {
			t.Helper()
			if code, resp := do(adminA, "PATCH", path, body, nil); code != want {
				t.Fatalf("%s = %d (%s), want %d", step, code, resp, want)
			}
		}
		patch("enable untested", `{"writeEnabled":true}`, http.StatusBadRequest)
		setStatus(sqlc.IntegrationStatusError)
		patch("enable after a failed test", `{"writeEnabled":true}`, http.StatusBadRequest)
		setStatus(sqlc.IntegrationStatusActive)
		patch("enable after a passing test", `{"writeEnabled":true}`, http.StatusOK)
		setStatus(sqlc.IntegrationStatusError)
		patch("edit with writes on while in error", `{"config":{"allowedContainers":["SWE"]},"writeEnabled":true}`, http.StatusOK)
		patch("disable while in error", `{"writeEnabled":false}`, http.StatusOK)
	})
}

func TestSameIntegrationOrigin(t *testing.T) {
	const base = "https://a.b"
	for other, want := range map[string]bool{
		"https://A.b:443":    true,
		"https://a.b/jira":   true,
		"https://a.b:8443":   false,
		"https://sub.a.b":    false,
		"http://a.b:443":     false,
		"https://a.b.evil.c": false,
	} {
		if sameIntegrationOrigin(base, other) != want || sameIntegrationOrigin(other, base) != want {
			t.Errorf("sameIntegrationOrigin(%q, %q) != %v", base, other, want)
		}
	}
}
