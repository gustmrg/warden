package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"warden/api/internal/alerts"
	"warden/api/internal/auth"
	"warden/api/internal/crypto"
	"warden/api/internal/evaluator"
	"warden/api/internal/githubapp"
	"warden/api/internal/ingest"
	"warden/api/internal/pull"
	"warden/api/internal/remediation"
	"warden/api/internal/sbom"
	"warden/api/internal/sources"
	"warden/api/internal/store"
)

func TestHTTPAPIWithPostgres(t *testing.T) {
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

	dbName := "warden_http_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := adminConn.Exec(ctx, fmt.Sprintf("CREATE DATABASE %s", dbName)); err != nil {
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

	// Mock external vulnerability sources (OSV, KEV, EPSS) and the GitHub App API
	var (
		githubMu           sync.Mutex
		githubTokenCount   int
		githubTokenBodies  []string
		githubJWTAuthCalls int
	)
	mockSources := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(r.URL.Path, "/github/app") {
			// App endpoints authenticate with a signed JWT (header.claims.signature).
			if parts := strings.Split(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), "."); len(parts) != 3 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			githubMu.Lock()
			githubJWTAuthCalls++
			githubMu.Unlock()
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/github/app":
			_, _ = w.Write([]byte(`{"slug":"warden-autofix"}`))
			return
		case r.Method == http.MethodGet && r.URL.Path == "/github/app/installations/77":
			_, _ = w.Write([]byte(`{"permissions":{"contents":"write","metadata":"read","pull_requests":"write"},"suspended_at":null}`))
			return
		case r.Method == http.MethodGet && r.URL.Path == "/github/app/installations/88":
			_, _ = w.Write([]byte(`{"permissions":{"contents":"read","metadata":"read"},"suspended_at":null}`))
			return
		case r.Method == http.MethodPost && (r.URL.Path == "/github/app/installations/77/access_tokens" || r.URL.Path == "/github/app/installations/88/access_tokens"):
			raw, _ := io.ReadAll(r.Body)
			githubMu.Lock()
			githubTokenCount++
			n := githubTokenCount
			githubTokenBodies = append(githubTokenBodies, string(raw))
			githubMu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"token":"ghs_minted_%d","expires_at":"2030-01-01T00:00:00Z"}`, n)
			return
		case r.Method == http.MethodGet && r.URL.Path == "/github/users/warden-autofix[bot]":
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ghs_minted_") {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"login":"warden-autofix[bot]","id":4242}`))
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/osv/querybatch":
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-test-1","modified":"2026-01-02T00:00:00Z"}]}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/osv/vulns/GHSA-test-1":
			_, _ = w.Write([]byte(`{
				"id":"GHSA-test-1",
				"aliases":["CVE-2026-9999"],
				"summary":"Prototype pollution in lodash",
				"details":"Full description",
				"modified":"2026-01-02T00:00:00Z",
				"published":"2026-01-01T00:00:00Z",
				"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
				"affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]
			}`))
		case r.Method == http.MethodGet && r.URL.Path == "/kev":
			_, _ = w.Write([]byte(`{"catalogVersion":"2026.01.01","vulnerabilities":[{"cveID":"CVE-2026-9999"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/epss":
			_, _ = w.Write([]byte(`{"data":[{"cve":"CVE-2026-9999","epss":"0.42"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockSources.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	secrets := crypto.NewSecretBox(key)
	httpClient := mockSources.Client()

	osvClient := &sources.OSVClient{HTTPClient: httpClient, BaseURL: mockSources.URL + "/osv"}
	kevClient := &sources.KEVClient{HTTPClient: httpClient, FeedURL: mockSources.URL + "/kev"}
	epssClient := &sources.EPSSClient{HTTPClient: httpClient, BaseURL: mockSources.URL + "/epss"}
	nvdClient := sources.NewNVDClient(httpClient, "")
	alertSvc := alerts.NewService(st, secrets, "https://warden.local", alerts.NewDiscordProvider(httpClient), nil)
	evalSvc := evaluator.NewService(st, osvClient, kevClient, epssClient, nvdClient, alertSvc)
	ingestSvc := ingest.NewService(st, evalSvc)
	githubApps := &githubapp.Client{HTTPClient: httpClient, BaseURL: mockSources.URL + "/github"}
	pullSvc := pull.NewService(st, ingestSvc, secrets, githubApps, "")

	authSvc := auth.NewService(st, auth.Options{
		BootstrapAdminEmail: "admin@test.local",
		AllowedDomains:      []string{"test.local"},
	})
	adminUser, err := authSvc.CompleteOIDCLogin(ctx, auth.ProviderGoogle, auth.OIDCClaims{
		Subject:       "google-sub-admin",
		Email:         "admin@test.local",
		EmailVerified: true,
		Name:          "Admin Test",
	})
	if err != nil {
		t.Fatalf("bootstrap admin login: %v", err)
	}
	sessionToken, _, err := authSvc.CreateSession(ctx, adminUser.ID, "test-agent")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	authedClient := &http.Client{}
	doAuthed := func(req *http.Request) (*http.Response, error) {
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sessionToken})
		return authedClient.Do(req)
	}

	remediationSvc := remediation.NewService(st, secrets, githubApps)
	workerToken := "wdn_worker_test_secret_123456"
	srv := NewServer(st, secrets, authSvc, ingestSvc, evalSvc, pullSvc, alertSvc, remediationSvc, githubApps, workerToken, "", nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 0. Unauthenticated request to /api/v1/projects returns 401
	unauthResp, err := http.Get(ts.URL + "/api/v1/projects")
	if err != nil || unauthResp.StatusCode != 401 {
		t.Fatalf("expected 401 for unauthenticated request, got %v %v", unauthResp, err)
	}
	unauthResp.Body.Close()

	// 1. Health
	resp, err := http.Get(ts.URL + "/health")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("health failed: %v %v", resp, err)
	}
	resp.Body.Close()

	// 2. Create project
	createProjReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/projects", strings.NewReader(`{"name":"payments-api","repoRef":"org/payments-api"}`))
	createProjReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(createProjReq)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("create project failed: %v %v", resp, err)
	}
	var createdProj struct {
		Project struct {
			ID string `json:"id"`
		} `json:"project"`
		IngestToken struct {
			Token string `json:"token"`
		} `json:"ingestToken"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&createdProj); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if createdProj.Project.ID == "" || !strings.HasPrefix(createdProj.IngestToken.Token, "wdn_") {
		t.Fatalf("unexpected project/token: %+v", createdProj)
	}

	// 3. Ingest CycloneDX SBOM
	sbomBody := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"components": [{
			"type": "library",
			"name": "lodash",
			"version": "4.17.20",
			"purl": "pkg:npm/lodash@4.17.20"
		}]
	}`
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/ingest", strings.NewReader(sbomBody))
	req.Header.Set("Authorization", "Bearer "+createdProj.IngestToken.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Commit", "abc1234")
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("first ingest failed: %v %v", resp, err)
	}
	var ingestResp struct {
		Deduplicated    bool `json:"deduplicated"`
		ComponentsCount int  `json:"componentsCount"`
		Evaluation      struct {
			FindingsOpened int `json:"findingsOpened"`
		} `json:"evaluation"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&ingestResp); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if ingestResp.Deduplicated || ingestResp.ComponentsCount != 1 || ingestResp.Evaluation.FindingsOpened != 1 {
		t.Fatalf("unexpected ingest response: %+v", ingestResp)
	}

	// 4. Duplicate ingest returns 200 deduplicated=true
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/ingest", strings.NewReader(sbomBody))
	req2.Header.Set("Authorization", "Bearer "+createdProj.IngestToken.Token)
	req2.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req2)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("duplicate ingest failed: %v %v", resp, err)
	}
	resp.Body.Close()

	// 5. List findings -> 1 critical KEV finding
	listFindingsReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/findings", nil)
	resp, err = doAuthed(listFindingsReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("list findings failed: %v %v", resp, err)
	}
	var findingsResp struct {
		Total    int `json:"total"`
		Findings []struct {
			ID       string `json:"id"`
			Advisory struct {
				CanonicalID string `json:"canonicalId"`
				Severity    string `json:"severity"`
				InKEV       bool   `json:"inKev"`
			} `json:"advisory"`
			Package struct {
				FixedVersion *string `json:"fixedVersion"`
			} `json:"package"`
		} `json:"findings"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&findingsResp); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if findingsResp.Total != 1 || findingsResp.Findings[0].Advisory.CanonicalID != "CVE-2026-9999" || !findingsResp.Findings[0].Advisory.InKEV {
		t.Fatalf("unexpected findings: %+v", findingsResp)
	}
	if findingsResp.Findings[0].Package.FixedVersion == nil || *findingsResp.Findings[0].Package.FixedVersion != "4.17.21" {
		t.Fatalf("unexpected fixedVersion: %+v", findingsResp.Findings[0].Package.FixedVersion)
	}

	// 6. Link ticket + triage finding
	findingID := findingsResp.Findings[0].ID
	patchTicket, _ := http.NewRequest(http.MethodPatch, ts.URL+"/api/v1/findings/"+findingID, bytes.NewBufferString(`{"externalIssueUrl":"https://linear.app/team/ENG-42","decidedBy":"dev"}`))
	resp, err = doAuthed(patchTicket)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("link ticket failed: %v %v", resp, err)
	}
	resp.Body.Close()

	patchTriage, _ := http.NewRequest(http.MethodPatch, ts.URL+"/api/v1/findings/"+findingID, bytes.NewBufferString(`{"status":"accepted","justification":"Temporarily mitigated by WAF","acceptedExpiresAt":"2027-01-01T00:00:00Z","decidedBy":"ana"}`))
	resp, err = doAuthed(patchTriage)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("triage failed: %v %v", resp, err)
	}
	resp.Body.Close()

	// 6b. Executive report reflects the accepted risk and exports CSV/PDF
	summaryReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/reports/summary", nil)
	resp, err = doAuthed(summaryReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("report summary failed: %v %v", resp, err)
	}
	var summary struct {
		Totals struct {
			Projects       int `json:"projects"`
			OpenProduction int `json:"openProduction"`
			AcceptedRisks  int `json:"acceptedRisks"`
		} `json:"totals"`
		Clients       []struct{ ID string } `json:"clients"`
		AcceptedRisks []struct {
			AdvisoryID    string `json:"advisoryId"`
			Justification string `json:"justification"`
			ExpiresAt     string `json:"expiresAt"`
		} `json:"acceptedRisks"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&summary); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if summary.Totals.Projects != 1 || summary.Totals.OpenProduction != 0 || summary.Totals.AcceptedRisks != 1 || len(summary.Clients) != 1 ||
		len(summary.AcceptedRisks) != 1 || summary.AcceptedRisks[0].AdvisoryID != "CVE-2026-9999" ||
		summary.AcceptedRisks[0].Justification != "Temporarily mitigated by WAF" {
		t.Fatalf("unexpected report summary: %+v", summary)
	}

	for query, wantStatus := range map[string]int{
		"?groupId=" + summary.Clients[0].ID: http.StatusOK,
		"?groupId=" + uuid.NewString():      http.StatusNotFound,
		"?groupId=not-a-uuid":               http.StatusBadRequest,
	} {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/reports/summary"+query, nil)
		resp, err = doAuthed(req)
		if err != nil || resp.StatusCode != wantStatus {
			t.Fatalf("report summary%s: expected %d, got %v %v", query, wantStatus, resp, err)
		}
		resp.Body.Close()
	}

	for format, want := range map[string]struct {
		contentType string
		marker      string
	}{
		"csv": {"text/csv; charset=utf-8", "CVE-2026-9999"},
		"pdf": {"application/pdf", "%PDF-"},
	} {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/reports/export?format="+format, nil)
		resp, err = doAuthed(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("export %s failed: %v %v", format, resp, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.Header.Get("Content-Type") != want.contentType || !strings.HasPrefix(resp.Header.Get("Content-Disposition"), "attachment;") ||
			!bytes.Contains(body, []byte(want.marker)) {
			t.Fatalf("unexpected %s export: headers=%v", format, resp.Header)
		}
	}

	badFormatReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/reports/export?format=xlsx", nil)
	resp, err = doAuthed(badFormatReq)
	if err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported export format, got %v %v", resp, err)
	}
	resp.Body.Close()

	// Readers cannot access executive reports
	readerUser, err := authSvc.CompleteOIDCLogin(ctx, auth.ProviderGoogle, auth.OIDCClaims{
		Subject:       "google-sub-reader",
		Email:         "reader@test.local",
		EmailVerified: true,
		Name:          "Reader Test",
	})
	if err != nil {
		t.Fatalf("reader login: %v", err)
	}
	readerSession, _, err := authSvc.CreateSession(ctx, readerUser.ID, "test-agent")
	if err != nil {
		t.Fatalf("create reader session: %v", err)
	}
	readerReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/reports/export?format=csv", nil)
	readerReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: readerSession})
	resp, err = http.DefaultClient.Do(readerReq)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for reader report export, got %v %v", resp, err)
	}
	resp.Body.Close()

	// 7. Dependencies endpoint
	depsReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/projects/"+createdProj.Project.ID+"/dependencies", nil)
	resp, err = doAuthed(depsReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("dependencies failed: %v %v", resp, err)
	}
	var depsResp struct {
		Total        int `json:"total"`
		Dependencies []struct {
			Name     string `json:"name"`
			Affected bool   `json:"affected"`
		} `json:"dependencies"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&depsResp); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if depsResp.Total != 1 || !depsResp.Dependencies[0].Affected {
		t.Fatalf("unexpected dependencies: %+v", depsResp)
	}

	// 8. List projects shows latest snapshot + ecosystems
	projsReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/projects", nil)
	resp, err = doAuthed(projsReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("list projects failed: %v %v", resp, err)
	}
	var projsResp struct {
		Projects []struct {
			Ecosystems      []string `json:"ecosystems"`
			ComponentsCount int      `json:"componentsCount"`
			TotalFindings   int      `json:"totalFindings"`
		} `json:"projects"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&projsResp); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(projsResp.Projects) != 1 || len(projsResp.Projects[0].Ecosystems) != 1 || projsResp.Projects[0].Ecosystems[0] != "npm" || projsResp.Projects[0].ComponentsCount != 1 {
		t.Fatalf("unexpected projects: %+v", projsResp)
	}

	// 9. Dev login is off unless AUTH_DEV_LOGIN enables it
	devLoginBody := func(email string) *strings.Reader {
		return strings.NewReader(fmt.Sprintf(`{"email":%q}`, email))
	}
	resp, err = http.Post(ts.URL+"/api/v1/auth/dev/login", "application/json", devLoginBody("admin@test.local"))
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for dev login while disabled, got %v %v", resp, err)
	}
	resp.Body.Close()

	devAuthSvc := auth.NewService(st, auth.Options{
		BootstrapAdminEmail: "admin@test.local",
		DevLogin:            true,
	})
	devTS := httptest.NewServer(NewServer(st, secrets, devAuthSvc, ingestSvc, evalSvc, pullSvc, alertSvc, remediationSvc, githubApps, workerToken, "", nil).Handler())
	defer devTS.Close()

	resp, err = http.Get(devTS.URL + "/api/v1/auth/providers")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("providers failed: %v %v", resp, err)
	}
	var providers struct {
		Google bool `json:"google"`
		Dev    bool `json:"dev"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&providers); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if providers.Google || !providers.Dev {
		t.Fatalf("unexpected providers: %+v", providers)
	}

	// Same provisioning rules as SSO: an uninvited email outside the allowed domains is refused
	for email, wantStatus := range map[string]int{
		"not-an-email":         http.StatusBadRequest,
		"stranger@example.com": http.StatusForbidden,
	} {
		resp, err = http.Post(devTS.URL+"/api/v1/auth/dev/login", "application/json", devLoginBody(email))
		if err != nil || resp.StatusCode != wantStatus {
			t.Fatalf("dev login as %q: expected %d, got %v %v", email, wantStatus, resp, err)
		}
		resp.Body.Close()
	}

	// The existing admin signs in through the dev provider and keeps the admin role
	resp, err = http.Post(devTS.URL+"/api/v1/auth/dev/login", "application/json", devLoginBody("Admin@Test.local"))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("dev login as admin failed: %v %v", resp, err)
	}
	resp.Body.Close()
	var devSession *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName {
			devSession = c
		}
	}
	if devSession == nil || devSession.Value == "" || !devSession.HttpOnly {
		t.Fatalf("expected an HttpOnly session cookie, got %+v", resp.Cookies())
	}

	meReq, _ := http.NewRequest(http.MethodGet, devTS.URL+"/api/v1/auth/me", nil)
	meReq.AddCookie(devSession)
	resp, err = http.DefaultClient.Do(meReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("me with dev session failed: %v %v", resp, err)
	}
	var me struct {
		User struct {
			ID    string `json:"id"`
			Email string `json:"email"`
			Roles []struct {
				Role string `json:"role"`
			} `json:"roles"`
		} `json:"user"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&me); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if me.User.ID != adminUser.ID.String() || len(me.User.Roles) != 1 || me.User.Roles[0].Role != "admin" {
		t.Fatalf("unexpected dev session user: %+v", me.User)
	}

	// An active session close to expiry slides forward and the cookie is reissued; an expired one is refused
	devSessionHash := crypto.HashToken(devSession.Value)
	if _, err := st.Pool.Exec(ctx, `UPDATE user_session SET expires_at = now() + interval '10 minutes' WHERE token_hash = $1`, devSessionHash); err != nil {
		t.Fatal(err)
	}
	meReq, _ = http.NewRequest(http.MethodGet, devTS.URL+"/api/v1/auth/me", nil)
	meReq.AddCookie(devSession)
	resp, err = http.DefaultClient.Do(meReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("me near session expiry failed: %v %v", resp, err)
	}
	resp.Body.Close()
	var renewedCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName {
			renewedCookie = c
		}
	}
	if renewedCookie == nil || renewedCookie.Value != devSession.Value || time.Until(renewedCookie.Expires) < auth.DefaultSessionTTL-time.Hour {
		t.Fatalf("expected the session cookie to be reissued with a renewed expiry, got %+v", renewedCookie)
	}
	var storedExpiry time.Time
	if err := st.Pool.QueryRow(ctx, `SELECT expires_at FROM user_session WHERE token_hash = $1`, devSessionHash).Scan(&storedExpiry); err != nil {
		t.Fatal(err)
	}
	if time.Until(storedExpiry) < auth.DefaultSessionTTL-time.Hour {
		t.Fatalf("expected the stored session expiry to slide forward, got %v", storedExpiry)
	}

	if _, err := st.Pool.Exec(ctx, `UPDATE user_session SET expires_at = now() - interval '1 second' WHERE token_hash = $1`, devSessionHash); err != nil {
		t.Fatal(err)
	}
	meReq, _ = http.NewRequest(http.MethodGet, devTS.URL+"/api/v1/auth/me", nil)
	meReq.AddCookie(devSession)
	resp, err = http.DefaultClient.Do(meReq)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for an expired session, got %v %v", resp, err)
	}
	resp.Body.Close()

	// 8. Reusable Git credentials CRUD, project linking, rotation, and delete guard
	rawGitToken := "github_pat_11ABCDEFG_initialsecret1234"
	createCredReq, _ := http.NewRequest(
		http.MethodPost,
		ts.URL+"/api/v1/git-credentials",
		strings.NewReader(`{"name":"Acme Org","token":"`+rawGitToken+`"}`),
	)
	createCredReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(createCredReq)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("create git credential failed: %v %v", resp, err)
	}
	var createdCred struct {
		Credential struct {
			ID           string `json:"id"`
			Name         string `json:"name"`
			Provider     string `json:"provider"`
			TokenHint    string `json:"tokenHint"`
			ProjectCount int64  `json:"projectCount"`
		} `json:"credential"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&createdCred); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if createdCred.Credential.ID == "" || createdCred.Credential.Name != "Acme Org" || createdCred.Credential.Provider != "github" {
		t.Fatalf("unexpected created credential: %+v", createdCred.Credential)
	}
	if strings.Contains(createdCred.Credential.TokenHint, rawGitToken) || !strings.HasSuffix(createdCred.Credential.TokenHint, "1234") {
		t.Fatalf("unexpected tokenHint: %q", createdCred.Credential.TokenHint)
	}

	// Link credential to the existing project
	linkCredReq, _ := http.NewRequest(
		http.MethodPatch,
		ts.URL+"/api/v1/projects/"+createdProj.Project.ID,
		strings.NewReader(`{"gitCredentialId":"`+createdCred.Credential.ID+`"}`),
	)
	linkCredReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(linkCredReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("link git credential failed: %v %v", resp, err)
	}
	var linkedProj struct {
		Project struct {
			GitCredentialID *string `json:"gitCredentialId"`
		} `json:"project"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&linkedProj); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if linkedProj.Project.GitCredentialID == nil || *linkedProj.Project.GitCredentialID != createdCred.Credential.ID {
		t.Fatalf("expected gitCredentialId=%s, got %+v", createdCred.Credential.ID, linkedProj.Project.GitCredentialID)
	}

	// Deleting a credential in use must fail with 409 Conflict
	delBusyReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/v1/git-credentials/"+createdCred.Credential.ID, nil)
	resp, err = doAuthed(delBusyReq)
	if err != nil || resp.StatusCode != 409 {
		t.Fatalf("expected 409 deleting in-use credential, got %v %v", resp, err)
	}
	resp.Body.Close()

	// Rotate token and rename in place
	rotateReq, _ := http.NewRequest(
		http.MethodPatch,
		ts.URL+"/api/v1/git-credentials/"+createdCred.Credential.ID,
		strings.NewReader(`{"name":"Acme Corp","token":"github_pat_22HIJKLMN_rotated9876"}`),
	)
	rotateReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(rotateReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("rotate git credential failed: %v %v", resp, err)
	}
	var rotatedCred struct {
		Credential struct {
			Name         string `json:"name"`
			TokenHint    string `json:"tokenHint"`
			ProjectCount int64  `json:"projectCount"`
		} `json:"credential"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rotatedCred); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if rotatedCred.Credential.Name != "Acme Corp" || !strings.HasSuffix(rotatedCred.Credential.TokenHint, "9876") || rotatedCred.Credential.ProjectCount != 1 {
		t.Fatalf("unexpected rotated credential: %+v", rotatedCred.Credential)
	}

	// Unlink credential from project
	unlinkReq, _ := http.NewRequest(
		http.MethodPatch,
		ts.URL+"/api/v1/projects/"+createdProj.Project.ID,
		strings.NewReader(`{"gitCredentialId":null}`),
	)
	unlinkReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(unlinkReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("unlink git credential failed: %v %v", resp, err)
	}
	resp.Body.Close()

	// Now deletion succeeds
	delFreeReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/v1/git-credentials/"+createdCred.Credential.ID, nil)
	resp, err = doAuthed(delFreeReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("delete unused git credential failed: %v %v", resp, err)
	}
	resp.Body.Close()

	// Pull project access validation on create/update and pull error persistence
	headErr := errors.New("fatal: could not read Username for 'https://github.com': terminal prompts disabled")
	headCalls := 0
	headSHA := "deadbeef1234567890"
	pullSvc.HeadResolver = func(_ context.Context, _ string, _ string) (string, error) {
		headCalls++
		if headErr != nil {
			return "", headErr
		}
		return headSHA, nil
	}
	scans := 0
	pullSvc.InventoryGenerator = func(_ context.Context, _ string, _ string) (sbom.TrivyReport, error) {
		scans++
		return sbom.TrivyReport{}, nil
	}

	// Creating a pull project when repo access fails returns 400 with actionable error
	badPullReq, _ := http.NewRequest(
		http.MethodPost,
		ts.URL+"/api/v1/projects",
		strings.NewReader(`{"name":"Private Pull","collectionMode":"pull","repoRef":"acme/private-repo"}`),
	)
	badPullReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(badPullReq)
	if err != nil || resp.StatusCode != 400 {
		t.Fatalf("expected 400 when pull repo access fails, got %v %v", resp, err)
	}
	badPullBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(badPullBody), "Attach a GitHub credential") {
		t.Fatalf("expected actionable auth message, got %s", badPullBody)
	}

	// Creating a pull project succeeds once repo is reachable
	headErr = nil
	okPullReq, _ := http.NewRequest(
		http.MethodPost,
		ts.URL+"/api/v1/projects",
		strings.NewReader(`{"name":"Public Pull","collectionMode":"pull","repoRef":"acme/public-repo"}`),
	)
	okPullReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(okPullReq)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("create pull project failed: %v %v", resp, err)
	}
	var createdPull struct {
		Project struct {
			ID            string  `json:"id"`
			LastPullError *string `json:"lastPullError"`
		} `json:"project"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&createdPull); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if createdPull.Project.LastPullError != nil {
		t.Fatalf("expected nil lastPullError on create, got %q", *createdPull.Project.LastPullError)
	}

	// Failing manual collect persists lastPullError and lastPullAttemptAt
	headErr = errors.New("fatal: could not read Username for 'https://github.com': terminal prompts disabled")
	failCollectReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/projects/"+createdPull.Project.ID+"/collect", nil)
	resp, err = doAuthed(failCollectReq)
	if err != nil || resp.StatusCode != 502 {
		t.Fatalf("expected 502 on failed collect, got %v %v", resp, err)
	}
	resp.Body.Close()

	getPullReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/projects/"+createdPull.Project.ID, nil)
	resp, err = doAuthed(getPullReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("get pull project failed: %v %v", resp, err)
	}
	var fetchedPull struct {
		Project struct {
			LastPullError     *string `json:"lastPullError"`
			LastPullAttemptAt *string `json:"lastPullAttemptAt"`
		} `json:"project"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&fetchedPull); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if fetchedPull.Project.LastPullError == nil || !strings.Contains(*fetchedPull.Project.LastPullError, "Attach a GitHub credential") {
		t.Fatalf("expected persisted lastPullError, got %+v", fetchedPull.Project)
	}
	if fetchedPull.Project.LastPullAttemptAt == nil {
		t.Fatal("expected persisted lastPullAttemptAt")
	}

	// Updating an unrelated setting does not re-check repo access and preserves lastPullError
	callsBefore := headCalls
	patchUnrelatedReq, _ := http.NewRequest(
		http.MethodPatch,
		ts.URL+"/api/v1/projects/"+createdPull.Project.ID,
		strings.NewReader(`{"staleAfterDays":30}`),
	)
	patchUnrelatedReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(patchUnrelatedReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("patch unrelated setting failed: %v %v", resp, err)
	}
	resp.Body.Close()
	if headCalls != callsBefore {
		t.Fatalf("expected HeadResolver not to be called for unrelated patch, calls=%d->%d", callsBefore, headCalls)
	}

	// Updating repoRef when access succeeds clears lastPullError
	headErr = nil
	patchRepoReq, _ := http.NewRequest(
		http.MethodPatch,
		ts.URL+"/api/v1/projects/"+createdPull.Project.ID,
		strings.NewReader(`{"repoRef":"acme/fixed-repo"}`),
	)
	patchRepoReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(patchRepoReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("patch repoRef failed: %v %v", resp, err)
	}
	var updatedPull struct {
		Project struct {
			LastPullError *string `json:"lastPullError"`
		} `json:"project"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&updatedPull); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if updatedPull.Project.LastPullError != nil {
		t.Fatalf("expected lastPullError to be cleared after valid repoRef update, got %q", *updatedPull.Project.LastPullError)
	}

	// Scheduled collection scans a repository again only when something changed since the last scan
	pullProjectID := uuid.MustParse(createdPull.Project.ID)
	pullProject, err := st.Queries.GetProjectByID(ctx, pullProjectID)
	if err != nil {
		t.Fatal(err)
	}
	expectScheduledScan := func(step string, want bool) {
		t.Helper()
		before := scans
		results, err := pullSvc.CollectPullProjects(ctx)
		if err != nil || len(results) != 1 || !results[0].OK || results[0].CommitSHA != headSHA {
			t.Fatalf("%s: unexpected scheduled collection: %+v %v", step, results, err)
		}
		if scanned := scans > before; scanned != want {
			t.Fatalf("%s: scanned = %v, want %v", step, scanned, want)
		}
		if !want && !results[0].Result.Deduplicated {
			t.Fatalf("%s: a skipped scan must be reported as deduplicated so the project is still re-evaluated", step)
		}
	}
	expectScheduledScan("first cycle", true)
	expectScheduledScan("same commit", false)
	headSHA = "feedface1234567890"
	expectScheduledScan("new commit", true)
	expectScheduledScan("same new commit", false)

	scansBefore := scans
	if res := pullSvc.CollectProject(ctx, pullProject); !res.OK || scans != scansBefore+1 {
		t.Fatalf("expected a manual collection to always scan, got %+v after %d scans", res, scans-scansBefore)
	}

	if _, err := ingestSvc.StoreInventory(ctx, pullProjectID, pullProject.OrganizationID, []sbom.Component{
		{PURL: "pkg:npm/pushed@1.0.0", Ecosystem: "npm", Name: "pushed", Version: "1.0.0", ManifestPath: "package-lock.json"},
	}, "pushed", sbom.FormatTrivyJSON); err != nil {
		t.Fatal(err)
	}
	expectScheduledScan("snapshot replaced by another ingest", true)
	headSHA = "unknown"
	expectScheduledScan("unknown HEAD", true)
	expectScheduledScan("unknown HEAD again", true)

	// Switching to push clears pull status
	patchPushReq, _ := http.NewRequest(
		http.MethodPatch,
		ts.URL+"/api/v1/projects/"+createdPull.Project.ID,
		strings.NewReader(`{"collectionMode":"push"}`),
	)
	patchPushReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(patchPushReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("switch to push failed: %v %v", resp, err)
	}
	var switchedPush struct {
		Project struct {
			LastPullError     *string `json:"lastPullError"`
			LastPullAttemptAt *string `json:"lastPullAttemptAt"`
		} `json:"project"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&switchedPush); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if switchedPush.Project.LastPullError != nil || switchedPush.Project.LastPullAttemptAt != nil {
		t.Fatalf("expected pull status cleared on switch to push, got %+v", switchedPush.Project)
	}

	// 9. Write-scoped Git credentials, coding agent profiles, and project remediation settings
	createReadOnlyReq, _ := http.NewRequest(
		http.MethodPost,
		ts.URL+"/api/v1/git-credentials",
		strings.NewReader(`{"name":"Read Only PAT","accessScope":"read","token":"github_pat_readonly_1234567890"}`),
	)
	createReadOnlyReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(createReadOnlyReq)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("create read-only git credential failed: %v %v", resp, err)
	}
	var roCred struct {
		Credential struct {
			ID          string `json:"id"`
			AccessScope string `json:"accessScope"`
		} `json:"credential"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&roCred); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if roCred.Credential.AccessScope != "read" {
		t.Fatalf("expected accessScope=read, got %q", roCred.Credential.AccessScope)
	}

	// Assigning a read-only credential for PR remediation must be rejected with 400
	badRemCredReq, _ := http.NewRequest(
		http.MethodPatch,
		ts.URL+"/api/v1/projects/"+createdProj.Project.ID,
		strings.NewReader(`{"remediationGitCredentialId":"`+roCred.Credential.ID+`"}`),
	)
	badRemCredReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(badRemCredReq)
	if err != nil || resp.StatusCode != 400 {
		t.Fatalf("expected 400 assigning read-only credential for remediation, got %v %v", resp, err)
	}
	resp.Body.Close()

	createWriteReq, _ := http.NewRequest(
		http.MethodPost,
		ts.URL+"/api/v1/git-credentials",
		strings.NewReader(`{"name":"PR Bot PAT","accessScope":"read_write","token":"github_pat_write_1234567890"}`),
	)
	createWriteReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(createWriteReq)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("create write git credential failed: %v %v", resp, err)
	}
	var rwCred struct {
		Credential struct {
			ID          string `json:"id"`
			AccessScope string `json:"accessScope"`
		} `json:"credential"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rwCred); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if rwCred.Credential.AccessScope != "read_write" {
		t.Fatalf("expected accessScope=read_write, got %q", rwCred.Credential.AccessScope)
	}

	// Create two coding agent profiles and verify default switching works atomically
	createClaudeReq, _ := http.NewRequest(
		http.MethodPost,
		ts.URL+"/api/v1/agent-profiles",
		strings.NewReader(`{"name":"Claude Code","preset":"claude","model":"claude-sonnet-4-6","extraArgs":["--max-turns","15"],"timeoutSeconds":600,"isDefault":true}`),
	)
	createClaudeReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(createClaudeReq)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("create claude agent profile failed: %v %v", resp, err)
	}
	var claudeProfile struct {
		Profile struct {
			ID        string   `json:"id"`
			Binary    string   `json:"binary"`
			IsDefault bool     `json:"isDefault"`
			ExtraArgs []string `json:"extraArgs"`
		} `json:"profile"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&claudeProfile); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if claudeProfile.Profile.Binary != "claude" || !claudeProfile.Profile.IsDefault || len(claudeProfile.Profile.ExtraArgs) != 2 {
		t.Fatalf("unexpected claude profile: %+v", claudeProfile.Profile)
	}

	createCodexReq, _ := http.NewRequest(
		http.MethodPost,
		ts.URL+"/api/v1/agent-profiles",
		strings.NewReader(`{"name":"Codex CLI","preset":"codex","isDefault":true}`),
	)
	createCodexReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(createCodexReq)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("create codex agent profile failed: %v %v", resp, err)
	}
	var codexProfile struct {
		Profile struct {
			ID        string `json:"id"`
			Binary    string `json:"binary"`
			IsDefault bool   `json:"isDefault"`
		} `json:"profile"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&codexProfile); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if codexProfile.Profile.Binary != "codex" || !codexProfile.Profile.IsDefault {
		t.Fatalf("unexpected codex profile: %+v", codexProfile.Profile)
	}

	// Assign remediation settings to the project
	updateRemProjReq, _ := http.NewRequest(
		http.MethodPatch,
		ts.URL+"/api/v1/projects/"+createdProj.Project.ID,
		strings.NewReader(`{
			"remediationGitCredentialId":"`+rwCred.Credential.ID+`",
			"defaultAgentProfileId":"`+claudeProfile.Profile.ID+`",
			"defaultBaseBranch":"main",
			"branchPrefix":"sec/fix-",
			"openPrAsDraft":false
		}`),
	)
	updateRemProjReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(updateRemProjReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("update project remediation settings failed: %v %v", resp, err)
	}
	var remProj struct {
		Project struct {
			RemediationGitCredentialID *string `json:"remediationGitCredentialId"`
			DefaultAgentProfileID      *string `json:"defaultAgentProfileId"`
			DefaultBaseBranch          *string `json:"defaultBaseBranch"`
			BranchPrefix               string  `json:"branchPrefix"`
			OpenPrAsDraft              bool    `json:"openPrAsDraft"`
		} `json:"project"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&remProj); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if remProj.Project.RemediationGitCredentialID == nil || *remProj.Project.RemediationGitCredentialID != rwCred.Credential.ID ||
		remProj.Project.DefaultAgentProfileID == nil || *remProj.Project.DefaultAgentProfileID != claudeProfile.Profile.ID ||
		remProj.Project.DefaultBaseBranch == nil || *remProj.Project.DefaultBaseBranch != "main" ||
		remProj.Project.BranchPrefix != "sec/fix-" || remProj.Project.OpenPrAsDraft {
		t.Fatalf("unexpected project remediation settings: %+v", remProj.Project)
	}

	// Downgrading an assigned remediation credential to read-only must fail with 409 Conflict
	downgradeReq, _ := http.NewRequest(
		http.MethodPatch,
		ts.URL+"/api/v1/git-credentials/"+rwCred.Credential.ID,
		strings.NewReader(`{"accessScope":"read"}`),
	)
	downgradeReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(downgradeReq)
	if err != nil || resp.StatusCode != 409 {
		t.Fatalf("expected 409 downgrading in-use remediation credential, got %v %v", resp, err)
	}
	resp.Body.Close()

	// List agent profiles and verify only codex is default and claude shows projectCount=1
	listAgentsReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/agent-profiles", nil)
	resp, err = doAuthed(listAgentsReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("list agent profiles failed: %v %v", resp, err)
	}
	var listedAgents struct {
		Profiles []struct {
			ID           string `json:"id"`
			IsDefault    bool   `json:"isDefault"`
			ProjectCount int64  `json:"projectCount"`
		} `json:"profiles"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&listedAgents); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(listedAgents.Profiles) != 2 {
		t.Fatalf("expected 2 agent profiles, got %d", len(listedAgents.Profiles))
	}
	defaultCount := 0
	for _, ap := range listedAgents.Profiles {
		if ap.IsDefault {
			defaultCount++
		}
		if ap.ID == claudeProfile.Profile.ID && ap.ProjectCount != 1 {
			t.Fatalf("expected claude profile projectCount=1, got %d", ap.ProjectCount)
		}
	}
	if defaultCount != 1 {
		t.Fatalf("expected exactly 1 default agent profile, got %d", defaultCount)
	}

	// Deleting an agent profile succeeds and clears project.defaultAgentProfileId via ON DELETE SET NULL
	delAgentReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/v1/agent-profiles/"+claudeProfile.Profile.ID, nil)
	resp, err = doAuthed(delAgentReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("delete agent profile failed: %v %v", resp, err)
	}
	resp.Body.Close()

	// Project-level agent timeout overrides the profile timeout and accepts 1 minute to 24 hours
	patchTimeout := func(body string) (int, *int32) {
		req, _ := http.NewRequest(http.MethodPatch, ts.URL+"/api/v1/projects/"+createdProj.Project.ID, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := doAuthed(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out struct {
			Project struct {
				RemediationTimeoutSeconds *int32 `json:"remediationTimeoutSeconds"`
			} `json:"project"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out.Project.RemediationTimeoutSeconds
	}
	if code, _ := patchTimeout(`{"remediationTimeoutSeconds":30}`); code != 400 {
		t.Fatalf("expected 400 for a project timeout below 60s, got %d", code)
	}
	if code, _ := patchTimeout(`{"remediationTimeoutSeconds":86401}`); code != 400 {
		t.Fatalf("expected 400 for a project timeout above 24h, got %d", code)
	}
	if code, got := patchTimeout(`{"remediationTimeoutSeconds":7200}`); code != 200 || got == nil || *got != 7200 {
		t.Fatalf("set project timeout = (%d, %v), want (200, 7200)", code, got)
	}
	if code, got := patchTimeout(`{"openPrAsDraft":false}`); code != 200 || got == nil || *got != 7200 {
		t.Fatalf("unrelated project update changed the timeout: (%d, %v)", code, got)
	}
	listTimeoutReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/projects", nil)
	resp, err = doAuthed(listTimeoutReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("list projects failed: %v %v", resp, err)
	}
	var listedTimeout struct {
		Projects []struct {
			ID                        string `json:"id"`
			RemediationTimeoutSeconds *int32 `json:"remediationTimeoutSeconds"`
		} `json:"projects"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&listedTimeout); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	for _, lp := range listedTimeout.Projects {
		if lp.ID == createdProj.Project.ID && (lp.RemediationTimeoutSeconds == nil || *lp.RemediationTimeoutSeconds != 7200) {
			t.Fatalf("project list missing timeout override: %v", lp.RemediationTimeoutSeconds)
		}
	}

	// 10. Remediation run lifecycle: trigger, conflict guard, worker claim/progress, and cancel
	reopenReq, _ := http.NewRequest(http.MethodPatch, ts.URL+"/api/v1/findings/"+findingID, strings.NewReader(`{"status":"open","note":"Reopen for automated fix"}`))
	reopenReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(reopenReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("reopen finding failed: %v %v", resp, err)
	}
	resp.Body.Close()

	triggerReq, _ := http.NewRequest(
		http.MethodPost,
		ts.URL+"/api/v1/projects/"+createdProj.Project.ID+"/remediations",
		strings.NewReader(`{"scopeType":"finding","findingId":"`+findingID+`"}`),
	)
	triggerReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(triggerReq)
	if err != nil || resp.StatusCode != 202 {
		t.Fatalf("trigger remediation failed: %v %v", resp, err)
	}
	var triggered struct {
		Run struct {
			ID               string   `json:"id"`
			Status           string   `json:"status"`
			BranchName       string   `json:"branchName"`
			BaseBranch       string   `json:"baseBranch"`
			OpenAsDraft      bool     `json:"openAsDraft"`
			AgentProfileName *string  `json:"agentProfileName"`
			PromptSnapshot   string   `json:"promptSnapshot"`
			FindingIDs       []string `json:"findingIds"`
		} `json:"run"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&triggered); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if triggered.Run.Status != "queued" || !strings.HasPrefix(triggered.Run.BranchName, "sec/fix-lodash-") ||
		triggered.Run.BaseBranch != "main" || triggered.Run.OpenAsDraft ||
		triggered.Run.AgentProfileName == nil || *triggered.Run.AgentProfileName != "Codex CLI" ||
		!strings.Contains(triggered.Run.PromptSnapshot, "CVE-2026-9999") || len(triggered.Run.FindingIDs) != 1 {
		t.Fatalf("unexpected triggered remediation run: %+v", triggered.Run)
	}

	// Second concurrent run for the same package must fail with 409 Conflict
	dupTriggerReq, _ := http.NewRequest(
		http.MethodPost,
		ts.URL+"/api/v1/projects/"+createdProj.Project.ID+"/remediations",
		strings.NewReader(`{"scopeType":"package","findingId":"`+findingID+`"}`),
	)
	dupTriggerReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(dupTriggerReq)
	if err != nil || resp.StatusCode != 409 {
		t.Fatalf("expected 409 for duplicate active package run, got %v %v", resp, err)
	}
	resp.Body.Close()

	// Unauthenticated worker claim is rejected
	unauthClaimReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/worker/remediations/claim", nil)
	resp, err = http.DefaultClient.Do(unauthClaimReq)
	if err != nil || resp.StatusCode != 401 {
		t.Fatalf("expected 401 for unauthenticated worker claim, got %v %v", resp, err)
	}
	resp.Body.Close()

	// Authenticated worker claims the queued run
	claimReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/worker/remediations/claim", nil)
	claimReq.Header.Set("Authorization", "Bearer "+workerToken)
	resp, err = http.DefaultClient.Do(claimReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("worker claim failed: %v %v", resp, err)
	}
	var claimed struct {
		Job struct {
			RunID       string `json:"runId"`
			RepoOwner   string `json:"repoOwner"`
			RepoName    string `json:"repoName"`
			GitHubToken string `json:"githubToken"`
			OrgSlug     string `json:"orgSlug"`
			GroupSlug   string `json:"groupSlug"`
			ProjectSlug string `json:"projectSlug"`
			Agent       struct {
				Binary         string `json:"binary"`
				Preset         string `json:"preset"`
				TimeoutSeconds int32  `json:"timeoutSeconds"`
			} `json:"agent"`
			Findings []struct {
				AdvisoryID  string `json:"advisoryId"`
				PackageName string `json:"packageName"`
				Version     string `json:"version"`
			} `json:"findings"`
		} `json:"job"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&claimed); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if claimed.Job.RunID != triggered.Run.ID || claimed.Job.RepoOwner != "org" || claimed.Job.RepoName != "payments-api" ||
		claimed.Job.GitHubToken != "github_pat_write_1234567890" || claimed.Job.Agent.Binary != "codex" ||
		claimed.Job.ProjectSlug != "payments-api" || claimed.Job.Agent.TimeoutSeconds != 7200 || len(claimed.Job.Findings) != 1 ||
		claimed.Job.Findings[0].AdvisoryID != "CVE-2026-9999" || claimed.Job.Findings[0].PackageName != "lodash" {
		t.Fatalf("unexpected claimed worker job: %+v", claimed.Job)
	}

	// Queue is now empty -> 204 No Content
	emptyClaimReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/worker/remediations/claim", nil)
	emptyClaimReq.Header.Set("Authorization", "Bearer "+workerToken)
	resp, err = http.DefaultClient.Do(emptyClaimReq)
	if err != nil || resp.StatusCode != 204 {
		t.Fatalf("expected 204 when queue empty, got %v %v", resp, err)
	}
	resp.Body.Close()

	// Worker appends incremental log chunks (with idempotent retry on seq=1)
	for _, body := range []string{
		`{"seq":1,"content":"{\"type\":\"thread.started\"}\n"}`,
		`{"seq":1,"content":"{\"type\":\"thread.started\"}\n"}`,
		`{"seq":2,"content":"{\"type\":\"item.completed\",\"item\":{\"id\":\"m1\",\"type\":\"agent_message\",\"text\":\"Upgraded lodash\"}}\n"}`,
	} {
		appendLogReq, _ := http.NewRequest(
			http.MethodPost,
			ts.URL+"/api/v1/worker/remediations/"+triggered.Run.ID+"/logs",
			strings.NewReader(body),
		)
		appendLogReq.Header.Set("Authorization", "Bearer "+workerToken)
		appendLogReq.Header.Set("Content-Type", "application/json")
		resp, err = http.DefaultClient.Do(appendLogReq)
		if err != nil || resp.StatusCode != 204 {
			t.Fatalf("worker append log failed: %v %v", resp, err)
		}
		resp.Body.Close()
	}

	// Incremental fetch afterSeq=1 returns only chunk 2
	incLogsReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/remediations/"+triggered.Run.ID+"/logs?afterSeq=1", nil)
	resp, err = doAuthed(incLogsReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("get incremental logs failed: %v %v", resp, err)
	}
	var incLogs struct {
		Chunks []struct {
			Seq     int32  `json:"seq"`
			Content string `json:"content"`
		} `json:"chunks"`
		NextSeq int32 `json:"nextSeq"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&incLogs); err != nil {
		t.Fatalf("decode incremental logs: %v", err)
	}
	resp.Body.Close()
	if len(incLogs.Chunks) != 1 || incLogs.Chunks[0].Seq != 2 || incLogs.NextSeq != 2 {
		t.Fatalf("unexpected incremental logs response: %+v", incLogs)
	}

	// Worker reports success with PR URL
	finishReq, _ := http.NewRequest(
		http.MethodPatch,
		ts.URL+"/api/v1/worker/remediations/"+triggered.Run.ID,
		strings.NewReader(`{
			"status":"succeeded",
			"workspacePath":"/home/warden/.warden/workspaces/org/pessoal/payments-api/abc12345",
			"commitSha":"deadbeef1234567890",
			"prUrl":"https://github.com/org/payments-api/pull/42",
			"prNumber":42,
			"summary":"Upgraded lodash to 4.17.21 and verified tests."
		}`),
	)
	finishReq.Header.Set("Authorization", "Bearer "+workerToken)
	finishReq.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(finishReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("worker update succeeded failed: %v %v", resp, err)
	}
	resp.Body.Close()

	// All log chunks remain available after the run completes
	allLogsReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/remediations/"+triggered.Run.ID+"/logs", nil)
	resp, err = doAuthed(allLogsReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("get full logs after completion failed: %v %v", resp, err)
	}
	var allLogs struct {
		Chunks []struct {
			Seq     int32  `json:"seq"`
			Content string `json:"content"`
		} `json:"chunks"`
		NextSeq int32 `json:"nextSeq"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&allLogs); err != nil {
		t.Fatalf("decode full logs: %v", err)
	}
	resp.Body.Close()
	if len(allLogs.Chunks) != 2 || allLogs.Chunks[0].Seq != 1 || allLogs.Chunks[1].Seq != 2 || allLogs.NextSeq != 2 {
		t.Fatalf("expected both chunks after completion, got %+v", allLogs)
	}

	// Editing the agent profile after the run must not rewrite the agent the run executed with
	renameAgentReq, _ := http.NewRequest(
		http.MethodPatch,
		ts.URL+"/api/v1/agent-profiles/"+codexProfile.Profile.ID,
		strings.NewReader(`{"name":"Codex renamed","model":"gpt-5-codex"}`),
	)
	renameAgentReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(renameAgentReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("rename codex agent profile failed: %v %v", resp, err)
	}
	resp.Body.Close()

	// List remediations filtered by findingId returns the succeeded run
	listRemReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/remediations?findingId="+findingID, nil)
	resp, err = doAuthed(listRemReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("list remediations failed: %v %v", resp, err)
	}
	var listedRem struct {
		Runs []struct {
			ID               string  `json:"id"`
			Status           string  `json:"status"`
			PRURL            *string `json:"prUrl"`
			PRNumber         *int32  `json:"prNumber"`
			AgentProfileName *string `json:"agentProfileName"`
			AgentModel       *string `json:"agentModel"`
		} `json:"runs"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&listedRem); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(listedRem.Runs) != 1 || listedRem.Runs[0].Status != "succeeded" ||
		listedRem.Runs[0].PRURL == nil || *listedRem.Runs[0].PRURL != "https://github.com/org/payments-api/pull/42" ||
		listedRem.Runs[0].PRNumber == nil || *listedRem.Runs[0].PRNumber != 42 {
		t.Fatalf("unexpected listed remediation runs: %+v", listedRem.Runs)
	}
	if name := listedRem.Runs[0].AgentProfileName; name == nil || *name != "Codex CLI" || listedRem.Runs[0].AgentModel != nil {
		t.Fatalf("listed run agent = %v / %v, want the claimed Codex CLI with no model", name, listedRem.Runs[0].AgentModel)
	}

	// Trigger a package-scoped run and cancel it while queued
	pkgTriggerReq, _ := http.NewRequest(
		http.MethodPost,
		ts.URL+"/api/v1/projects/"+createdProj.Project.ID+"/remediations",
		strings.NewReader(`{"scopeType":"package","findingId":"`+findingID+`","openAsDraft":true}`),
	)
	pkgTriggerReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(pkgTriggerReq)
	if err != nil || resp.StatusCode != 202 {
		t.Fatalf("trigger package remediation failed: %v %v", resp, err)
	}
	var pkgRun struct {
		Run struct {
			ID string `json:"id"`
		} `json:"run"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&pkgRun); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	cancelReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/remediations/"+pkgRun.Run.ID+"/cancel", nil)
	resp, err = doAuthed(cancelReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("cancel remediation failed: %v %v", resp, err)
	}
	resp.Body.Close()

	statusReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/worker/remediations/"+pkgRun.Run.ID+"/status", nil)
	statusReq.Header.Set("Authorization", "Bearer "+workerToken)
	resp, err = http.DefaultClient.Do(statusReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("worker status check failed: %v %v", resp, err)
	}
	var statusResp struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&statusResp); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if statusResp.Status != "cancelled" {
		t.Fatalf("expected cancelled status, got %q", statusResp.Status)
	}

	// A run whose agent justified making no changes ends as no_changes, and stays terminal
	resp, err = doAuthed(func() *http.Request {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/projects/"+createdProj.Project.ID+"/remediations",
			strings.NewReader(`{"scopeType":"package","findingId":"`+findingID+`"}`))
		req.Header.Set("Content-Type", "application/json")
		return req
	}())
	if err != nil || resp.StatusCode != 202 {
		t.Fatalf("trigger no-changes remediation failed: %v %v", resp, err)
	}
	var noChangesRun struct {
		Run struct {
			ID string `json:"id"`
		} `json:"run"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&noChangesRun); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	claimNoChangesReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/worker/remediations/claim", nil)
	claimNoChangesReq.Header.Set("Authorization", "Bearer "+workerToken)
	resp, err = http.DefaultClient.Do(claimNoChangesReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("worker claim of no-changes run failed: %v %v", resp, err)
	}
	resp.Body.Close()
	patchWorkerRun := func(runID, body string) int {
		req, _ := http.NewRequest(http.MethodPatch, ts.URL+"/api/v1/worker/remediations/"+runID, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+workerToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := patchWorkerRun(noChangesRun.Run.ID, `{"status":"no_changes","summary":"lodash is not reachable."}`); code != 200 {
		t.Fatalf("worker update no_changes = %d, want 200", code)
	}
	if code := patchWorkerRun(noChangesRun.Run.ID, `{"status":"failed","errorMessage":"late update"}`); code != 200 {
		t.Fatalf("late worker update = %d, want 200", code)
	}
	listNoChangesReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/remediations?status=no_changes", nil)
	resp, err = doAuthed(listNoChangesReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("list no_changes remediations failed: %v %v", resp, err)
	}
	var listedNoChanges struct {
		Runs []struct {
			ID           string  `json:"id"`
			Summary      *string `json:"summary"`
			ErrorMessage *string `json:"errorMessage"`
			FinishedAt   *string `json:"finishedAt"`
		} `json:"runs"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&listedNoChanges); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(listedNoChanges.Runs) != 1 || listedNoChanges.Runs[0].ID != noChangesRun.Run.ID ||
		listedNoChanges.Runs[0].Summary == nil || *listedNoChanges.Runs[0].Summary != "lodash is not reachable." ||
		listedNoChanges.Runs[0].ErrorMessage != nil || listedNoChanges.Runs[0].FinishedAt == nil {
		t.Fatalf("unexpected no_changes runs: %+v", listedNoChanges.Runs)
	}

	if code, got := patchTimeout(`{"remediationTimeoutSeconds":null}`); code != 200 || got != nil {
		t.Fatalf("clear project timeout = (%d, %v), want (200, nil)", code, got)
	}

	// Project-wide run covers every open finding and blocks narrower runs while active
	triggerRemediation := func(body string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/projects/"+createdProj.Project.ID+"/remediations", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := doAuthed(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	resp = triggerRemediation(`{"scopeType":"project"}`)
	if resp.StatusCode != 202 {
		t.Fatalf("trigger project remediation failed: %v", resp)
	}
	var projRun struct {
		Run struct {
			ID             string   `json:"id"`
			ScopeType      string   `json:"scopeType"`
			PackageKey     string   `json:"packageKey"`
			BranchName     string   `json:"branchName"`
			PromptSnapshot string   `json:"promptSnapshot"`
			FindingIDs     []string `json:"findingIds"`
		} `json:"run"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&projRun); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if projRun.Run.ScopeType != "project" || projRun.Run.PackageKey != "*" ||
		!strings.HasPrefix(projRun.Run.BranchName, "sec/fix-all-deps-") ||
		!strings.Contains(projRun.Run.PromptSnapshot, "CVE-2026-9999") || len(projRun.Run.FindingIDs) == 0 {
		t.Fatalf("unexpected project remediation run: %+v", projRun.Run)
	}

	for _, body := range []string{`{"scopeType":"project"}`, `{"scopeType":"package","findingId":"` + findingID + `"}`} {
		resp = triggerRemediation(body)
		resp.Body.Close()
		if resp.StatusCode != 409 {
			t.Fatalf("expected 409 while a project run is active for %s, got %d", body, resp.StatusCode)
		}
	}

	cancelProjReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/remediations/"+projRun.Run.ID+"/cancel", nil)
	resp, err = doAuthed(cancelProjReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("cancel project remediation failed: %v %v", resp, err)
	}
	resp.Body.Close()

	// An active package run blocks a project-wide run
	resp = triggerRemediation(`{"scopeType":"package","findingId":"` + findingID + `"}`)
	resp.Body.Close()
	if resp.StatusCode != 202 {
		t.Fatalf("trigger package remediation after project cancel failed: %d", resp.StatusCode)
	}
	resp = triggerRemediation(`{"scopeType":"project"}`)
	resp.Body.Close()
	if resp.StatusCode != 409 {
		t.Fatalf("expected 409 for project run while a package run is active, got %d", resp.StatusCode)
	}

	// GitHub App credentials: Warden checks the App with GitHub, then mints installation tokens per run
	appKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	appKeyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(appKey)}))
	createAppCredential := func(installationID int64, privateKey string) *http.Response {
		payload, _ := json.Marshal(map[string]any{
			"name":                 "Warden App",
			"kind":                 "github_app",
			"githubAppId":          12345,
			"githubInstallationId": installationID,
			"privateKey":           privateKey,
		})
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/git-credentials", bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		resp, err := doAuthed(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	resp = createAppCredential(77, "not a pem")
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("expected 400 for an invalid GitHub App private key, got %d", resp.StatusCode)
	}

	type appCredentialResponse struct {
		Credential struct {
			ID             string  `json:"id"`
			Kind           string  `json:"kind"`
			AccessScope    string  `json:"accessScope"`
			TokenHint      string  `json:"tokenHint"`
			GitHubBotLogin *string `json:"githubBotLogin"`
		} `json:"credential"`
	}
	resp = createAppCredential(88, appKeyPEM)
	if resp.StatusCode != 201 {
		t.Fatalf("create read-only GitHub App credential failed: %d", resp.StatusCode)
	}
	var roApp appCredentialResponse
	if err := json.NewDecoder(resp.Body).Decode(&roApp); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if roApp.Credential.AccessScope != "read" {
		t.Fatalf("expected read scope from an installation without write access, got %+v", roApp.Credential)
	}

	resp = createAppCredential(77, appKeyPEM)
	if resp.StatusCode != 201 {
		t.Fatalf("create GitHub App credential failed: %d", resp.StatusCode)
	}
	var rwApp appCredentialResponse
	if err := json.NewDecoder(resp.Body).Decode(&rwApp); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if rwApp.Credential.Kind != "github_app" || rwApp.Credential.AccessScope != "read_write" ||
		rwApp.Credential.GitHubBotLogin == nil || *rwApp.Credential.GitHubBotLogin != "warden-autofix[bot]" ||
		strings.Contains(rwApp.Credential.TokenHint, "PRIVATE KEY") {
		t.Fatalf("unexpected GitHub App credential: %+v", rwApp.Credential)
	}

	// Pull mode mints a read-only token limited to the project's repository
	var pullTokens []string
	pullSvc.HeadResolver = func(_ context.Context, _ string, token string) (string, error) {
		pullTokens = append(pullTokens, token)
		return "cafebabe1234567890", nil
	}
	appPullPayload := `{"name":"App Pull","collectionMode":"pull","repoRef":"acme/app-pull-repo","gitCredentialId":"` + roApp.Credential.ID + `"}`
	appPullReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/projects", strings.NewReader(appPullPayload))
	appPullReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(appPullReq)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("create pull project with GitHub App credential failed: %v %v", resp, err)
	}
	resp.Body.Close()
	githubMu.Lock()
	pullMintBody := githubTokenBodies[len(githubTokenBodies)-1]
	githubMu.Unlock()
	if len(pullTokens) != 1 || !strings.HasPrefix(pullTokens[0], "ghs_minted_") ||
		pullMintBody != `{"permissions":{"contents":"read"},"repositories":["app-pull-repo"]}` {
		t.Fatalf("expected a read-only token for app-pull-repo, got tokens %v and mint request %s", pullTokens, pullMintBody)
	}

	// A GitHub App credential cannot be edited with a token
	tokenOnAppReq, _ := http.NewRequest(http.MethodPatch, ts.URL+"/api/v1/git-credentials/"+rwApp.Credential.ID, strings.NewReader(`{"token":"ghp_1234567890abcdef"}`))
	tokenOnAppReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(tokenOnAppReq)
	if err != nil || resp.StatusCode != 400 {
		t.Fatalf("expected 400 when setting a token on a GitHub App credential, got %v %v", resp, err)
	}
	resp.Body.Close()

	useAppReq, _ := http.NewRequest(http.MethodPatch, ts.URL+"/api/v1/projects/"+createdProj.Project.ID,
		strings.NewReader(`{"remediationGitCredentialId":"`+rwApp.Credential.ID+`"}`))
	useAppReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(useAppReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("assign GitHub App credential for remediation failed: %v %v", resp, err)
	}
	resp.Body.Close()

	// Saving an App credential checks it again; moving to a read-only installation is refused while it backs remediation
	patchAppCredential := func(body string) (int, appCredentialResponse) {
		req, _ := http.NewRequest(http.MethodPatch, ts.URL+"/api/v1/git-credentials/"+rwApp.Credential.ID, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := doAuthed(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out appCredentialResponse
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	if code, _ := patchAppCredential(`{"githubInstallationId":88}`); code != 409 {
		t.Fatalf("expected 409 when a remediation App credential moves to a read-only installation, got %d", code)
	}
	githubMu.Lock()
	jwtCallsBefore := githubJWTAuthCalls
	githubMu.Unlock()
	code, renamed := patchAppCredential(`{"name":"Warden autofix","githubInstallationId":77}`)
	githubMu.Lock()
	rechecked := githubJWTAuthCalls > jwtCallsBefore
	githubMu.Unlock()
	if code != 200 || renamed.Credential.AccessScope != "read_write" || !rechecked {
		t.Fatalf("expected the App to be checked again on save, got %d %+v (rechecked=%v)", code, renamed.Credential, rechecked)
	}

	// The queued package run picks up the App credential at claim time
	appClaimReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/worker/remediations/claim", nil)
	appClaimReq.Header.Set("Authorization", "Bearer "+workerToken)
	resp, err = http.DefaultClient.Do(appClaimReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("worker claim with GitHub App credential failed: %v %v", resp, err)
	}
	var appClaimed struct {
		Job struct {
			RunID                string  `json:"runId"`
			GitHubToken          string  `json:"githubToken"`
			GitHubTokenExpiresAt *string `json:"githubTokenExpiresAt"`
			CommitAuthor         *struct {
				Name  string `json:"name"`
				Email string `json:"email"`
			} `json:"commitAuthor"`
		} `json:"job"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&appClaimed); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !strings.HasPrefix(appClaimed.Job.GitHubToken, "ghs_minted_") || appClaimed.Job.GitHubTokenExpiresAt == nil ||
		appClaimed.Job.CommitAuthor == nil || appClaimed.Job.CommitAuthor.Name != "warden-autofix[bot]" ||
		appClaimed.Job.CommitAuthor.Email != "4242+warden-autofix[bot]@users.noreply.github.com" {
		t.Fatalf("unexpected job for a GitHub App credential: %+v", appClaimed.Job)
	}
	githubMu.Lock()
	lastTokenBody := githubTokenBodies[len(githubTokenBodies)-1]
	githubMu.Unlock()
	var mintRequest struct {
		Repositories []string          `json:"repositories"`
		Permissions  map[string]string `json:"permissions"`
	}
	if err := json.Unmarshal([]byte(lastTokenBody), &mintRequest); err != nil {
		t.Fatal(err)
	}
	if len(mintRequest.Repositories) != 1 || mintRequest.Repositories[0] != "payments-api" ||
		mintRequest.Permissions["contents"] != "write" || mintRequest.Permissions["pull_requests"] != "write" {
		t.Fatalf("expected a token limited to payments-api with write access, got %s", lastTokenBody)
	}

	refreshToken := func(runID string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/worker/remediations/"+runID+"/github-token", nil)
		req.Header.Set("Authorization", "Bearer "+workerToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	resp = refreshToken(appClaimed.Job.RunID)
	if resp.StatusCode != 200 {
		t.Fatalf("refresh GitHub App token failed: %d", resp.StatusCode)
	}
	var refreshed struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&refreshed); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !strings.HasPrefix(refreshed.Token, "ghs_minted_") || refreshed.Token == appClaimed.Job.GitHubToken {
		t.Fatalf("expected a newly minted token, got %q (claimed %q)", refreshed.Token, appClaimed.Job.GitHubToken)
	}

	if code := patchWorkerRun(appClaimed.Job.RunID, `{"status":"failed","errorMessage":"agent failed"}`); code != 200 {
		t.Fatalf("worker update failed = %d, want 200", code)
	}
	resp = refreshToken(appClaimed.Job.RunID)
	resp.Body.Close()
	if resp.StatusCode != 409 {
		t.Fatalf("expected 409 when refreshing a token for a finished run, got %d", resp.StatusCode)
	}

	unauthRefreshReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/worker/remediations/"+appClaimed.Job.RunID+"/github-token", nil)
	resp, err = http.DefaultClient.Do(unauthRefreshReq)
	if err != nil || resp.StatusCode != 401 {
		t.Fatalf("expected 401 for an unauthenticated token refresh, got %v %v", resp, err)
	}
	resp.Body.Close()

	// Remediation run telemetry: CLI snapshot survives profile edits, usage/cost and logTruncated persist
	resp = triggerRemediation(`{"scopeType":"package","findingId":"` + findingID + `"}`)
	if resp.StatusCode != 202 {
		t.Fatalf("trigger telemetry run failed: %d", resp.StatusCode)
	}
	var telemetryTriggered struct {
		Run struct {
			ID             string  `json:"id"`
			AgentProfileID *string `json:"agentProfileId"`
			AgentPreset    *string `json:"agentPreset"`
			AgentCLIBinary *string `json:"agentCliBinary"`
			LogTruncated   bool    `json:"logTruncated"`
		} `json:"run"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&telemetryTriggered); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if telemetryTriggered.Run.AgentProfileID == nil || telemetryTriggered.Run.AgentPreset == nil ||
		telemetryTriggered.Run.AgentCLIBinary == nil || telemetryTriggered.Run.LogTruncated {
		t.Fatalf("unexpected queued telemetry run: %+v", telemetryTriggered.Run)
	}
	origPreset := *telemetryTriggered.Run.AgentPreset
	origBinary := *telemetryTriggered.Run.AgentCLIBinary

	claimTelReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/worker/remediations/claim", nil)
	claimTelReq.Header.Set("Authorization", "Bearer "+workerToken)
	resp, err = http.DefaultClient.Do(claimTelReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("claim telemetry run failed: %v %v", resp, err)
	}
	resp.Body.Close()

	// Mutate the profile after claim; the claimed run must keep its snapshotted preset and binary.
	mutateProfReq, _ := http.NewRequest(http.MethodPatch, ts.URL+"/api/v1/agent-profiles/"+*telemetryTriggered.Run.AgentProfileID,
		strings.NewReader(`{"preset":"gemini","binary":"gemini-custom"}`))
	mutateProfReq.Header.Set("Content-Type", "application/json")
	resp, err = doAuthed(mutateProfReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("mutate agent profile after claim failed: %v %v", resp, err)
	}
	resp.Body.Close()

	// Exceed the 4 MB per-run log cap with 17 x 256 KB chunks and verify logTruncated flips to true.
	bigChunk, _ := json.Marshal(map[string]any{"seq": 1, "content": strings.Repeat("a", 256*1024)})
	for seq := 1; seq <= 17; seq++ {
		if seq > 1 {
			bigChunk, _ = json.Marshal(map[string]any{"seq": seq, "content": strings.Repeat("a", 256*1024)})
		}
		logReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/worker/remediations/"+telemetryTriggered.Run.ID+"/logs", bytes.NewReader(bigChunk))
		logReq.Header.Set("Authorization", "Bearer "+workerToken)
		logReq.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(logReq)
		if err != nil || resp.StatusCode != 204 {
			t.Fatalf("append log chunk %d failed: %v %v", seq, resp, err)
		}
		resp.Body.Close()
	}

	if code := patchWorkerRun(telemetryTriggered.Run.ID, `{
		"status":"succeeded",
		"agentModel":"claude-sonnet-4-6-resolved",
		"usage":{"inputTokens":2000,"outputTokens":450,"cacheReadTokens":8000,"cacheWriteTokens":500,"totalTokens":10950,"costUsd":0.045},
		"report":{
			"summary":"Upgraded lodash to 4.17.21.",
			"packages":[{"name":"lodash","from":"4.17.20","to":"4.17.21","status":"fixed"}],
			"files":[{"path":"package.json","added":1,"deleted":1,"summary":"Bump lodash"}],
			"checks":[{"command":"npm test","result":"passed"}],
			"trivyNote":"Trivy lockfile scan: lodash now resolves to 4.17.21."
		}
	}`); code != 200 {
		t.Fatalf("worker update telemetry run = %d, want 200", code)
	}

	getTelReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/remediations/"+telemetryTriggered.Run.ID, nil)
	resp, err = doAuthed(getTelReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("get telemetry run failed: %v %v", resp, err)
	}
	var telDetail struct {
		Run struct {
			AgentModel     *string `json:"agentModel"`
			AgentPreset    *string `json:"agentPreset"`
			AgentCLIBinary *string `json:"agentCliBinary"`
			LogTruncated   bool    `json:"logTruncated"`
			Usage          *struct {
				InputTokens      *int64   `json:"inputTokens"`
				OutputTokens     *int64   `json:"outputTokens"`
				CacheReadTokens  *int64   `json:"cacheReadTokens"`
				CacheWriteTokens *int64   `json:"cacheWriteTokens"`
				TotalTokens      *int64   `json:"totalTokens"`
				CostUSD          *float64 `json:"costUsd"`
			} `json:"usage"`
			Report *struct {
				Summary   string `json:"summary"`
				TrivyNote string `json:"trivyNote"`
				Packages  []struct {
					Name   string `json:"name"`
					Status string `json:"status"`
				} `json:"packages"`
			} `json:"report"`
			Findings []struct {
				ID          string `json:"id"`
				AdvisoryID  string `json:"advisoryId"`
				PackageName string `json:"packageName"`
			} `json:"findings"`
		} `json:"run"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&telDetail); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if telDetail.Run.AgentPreset == nil || *telDetail.Run.AgentPreset != origPreset ||
		telDetail.Run.AgentCLIBinary == nil || *telDetail.Run.AgentCLIBinary != origBinary {
		t.Fatalf("expected snapshotted CLI (%s, %s), got (%v, %v)", origPreset, origBinary, telDetail.Run.AgentPreset, telDetail.Run.AgentCLIBinary)
	}
	if telDetail.Run.AgentModel == nil || *telDetail.Run.AgentModel != "claude-sonnet-4-6-resolved" {
		t.Fatalf("expected effective model claude-sonnet-4-6-resolved, got %v", telDetail.Run.AgentModel)
	}
	if !telDetail.Run.LogTruncated {
		t.Fatalf("expected logTruncated=true after exceeding 4 MB log cap")
	}
	if telDetail.Run.Usage == nil || telDetail.Run.Usage.TotalTokens == nil || *telDetail.Run.Usage.TotalTokens != 10950 ||
		telDetail.Run.Usage.CostUSD == nil || *telDetail.Run.Usage.CostUSD != 0.045 {
		t.Fatalf("unexpected persisted usage: %+v", telDetail.Run.Usage)
	}
	if telDetail.Run.Report == nil || telDetail.Run.Report.Summary != "Upgraded lodash to 4.17.21." ||
		len(telDetail.Run.Report.Packages) != 1 || telDetail.Run.Report.TrivyNote == "" {
		t.Fatalf("unexpected persisted report: %+v", telDetail.Run.Report)
	}
	if len(telDetail.Run.Findings) == 0 || telDetail.Run.Findings[0].ID != findingID ||
		telDetail.Run.Findings[0].AdvisoryID != "CVE-2026-9999" {
		t.Fatalf("unexpected enriched findings on run detail: %+v", telDetail.Run.Findings)
	}
}
