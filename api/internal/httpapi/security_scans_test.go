package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"warden/api/internal/auth"
	"warden/api/internal/store"
	"warden/api/internal/store/sqlc"
)

func TestParseSecurityScanEnums(t *testing.T) {
	if cat, ok := parseSecurityFindingCategory("DAST"); !ok || cat != sqlc.SecurityFindingCategoryDast {
		t.Fatalf("parseSecurityFindingCategory(DAST) = %q, %v", cat, ok)
	}
	if _, ok := parseSecurityFindingCategory("invalid"); ok {
		t.Fatalf("expected invalid category to fail")
	}
	if src, ok := parseSecurityScanSource("http_tls"); !ok || src != sqlc.SecurityScanSourceHttpTls {
		t.Fatalf("parseSecurityScanSource(http_tls) = %q, %v", src, ok)
	}
	if _, ok := parseSecurityScanSource("unknown"); ok {
		t.Fatalf("expected invalid source to fail")
	}
	if st, ok := parseSecurityScanStatus("queued"); !ok || st != sqlc.SecurityScanStatusQueued {
		t.Fatalf("parseSecurityScanStatus(queued) = %q, %v", st, ok)
	}
	if _, ok := parseSecurityScanStatus("bogus"); ok {
		t.Fatalf("expected invalid status to fail")
	}
}

func TestIngestSARIF_RequiresBearerToken(t *testing.T) {
	srv := NewServer(nil, nil, nil, nil, nil, nil, nil, nil, nil, "", "", nil)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/sarif", strings.NewReader(`{}`))
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestSecurityScansHTTPAPIWithPostgres(t *testing.T) {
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

	dbName := "warden_secscan_" + strings.ReplaceAll(uuid.NewString(), "-", "")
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

	authSvc := auth.NewService(st, auth.Options{DevLogin: true, SessionTTL: time.Hour})
	srv := NewServer(st, nil, authSvc, nil, nil, nil, nil, nil, nil, "", "", nil)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	// Sign in via dev login (first user becomes admin).
	loginResp, err := http.Post(ts.URL+"/api/v1/auth/dev/login", "application/json", strings.NewReader(`{"email":"admin@example.com"}`))
	if err != nil || loginResp.StatusCode != http.StatusOK {
		t.Fatalf("dev login failed: err=%v status=%v", err, loginResp)
	}
	cookies := loginResp.Cookies()
	loginResp.Body.Close()

	doAuth := func(method, path string, body string) *http.Response {
		req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Create project to get ingest token.
	projResp := doAuth(http.MethodPost, "/api/v1/projects", `{"name":"Web App"}`)
	if projResp.StatusCode != http.StatusCreated {
		t.Fatalf("create project status = %d", projResp.StatusCode)
	}
	var projData struct {
		Project struct {
			ID string `json:"id"`
		} `json:"project"`
		IngestToken struct {
			Token string `json:"token"`
		} `json:"ingestToken"`
	}
	if err := json.NewDecoder(projResp.Body).Decode(&projData); err != nil {
		t.Fatal(err)
	}
	projResp.Body.Close()

	// Upload SARIF with 2 findings.
	sarif1 := `{
		"version":"2.1.0",
		"runs":[{
			"tool":{"driver":{"name":"Semgrep","version":"1.0.0"}},
			"results":[
				{"ruleId":"rule-a","level":"error","message":{"text":"Issue A"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":10}}}]},
				{"ruleId":"rule-b","level":"warning","message":{"text":"Issue B"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"b.go"},"region":{"startLine":20}}}]}
			]
		}]
	}`
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/ingest/sarif", bytes.NewBufferString(sarif1))
	req.Header.Set("Authorization", "Bearer "+projData.IngestToken.Token)
	req.Header.Set("X-Commit", "deadbeef")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest sarif 1 failed: err=%v status=%v", err, resp)
	}
	resp.Body.Close()

	// List open findings (expect 2).
	listResp := doAuth(http.MethodGet, "/api/v1/security-findings?projectId="+projData.Project.ID, "")
	var listData struct {
		Total    int                  `json:"total"`
		Findings []securityFindingDTO `json:"findings"`
	}
	if err := json.NewDecoder(listResp.Body).Decode(&listData); err != nil {
		t.Fatal(err)
	}
	listResp.Body.Close()
	if listData.Total != 2 {
		t.Fatalf("got %d findings, want 2", listData.Total)
	}

	// Triage one finding as accepted, then reopen.
	targetID := listData.Findings[0].ID.String()
	exp := time.Now().UTC().Add(48 * time.Hour).Format(time.RFC3339)
	triageResp := doAuth(http.MethodPatch, "/api/v1/security-findings/"+targetID, fmt.Sprintf(`{"status":"accepted","justification":"Mitigated by WAF","acceptedExpiresAt":%q}`, exp))
	if triageResp.StatusCode != http.StatusOK {
		t.Fatalf("triage accept status = %d", triageResp.StatusCode)
	}
	triageResp.Body.Close()

	reopenResp := doAuth(http.MethodPatch, "/api/v1/security-findings/"+targetID, `{"status":"open","note":"Reopening for fix"}`)
	if reopenResp.StatusCode != http.StatusOK {
		t.Fatalf("triage reopen status = %d", reopenResp.StatusCode)
	}
	reopenResp.Body.Close()

	// Upload second SARIF with only rule-a: rule-b should auto-resolve.
	sarif2 := `{
		"version":"2.1.0",
		"runs":[{
			"tool":{"driver":{"name":"Semgrep","version":"1.0.0"}},
			"results":[
				{"ruleId":"rule-a","level":"error","message":{"text":"Issue A"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":10}}}]}
			]
		}]
	}`
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/ingest/sarif", bytes.NewBufferString(sarif2))
	req2.Header.Set("Authorization", "Bearer "+projData.IngestToken.Token)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil || resp2.StatusCode != http.StatusCreated {
		t.Fatalf("ingest sarif 2 failed: err=%v status=%v", err, resp2)
	}
	resp2.Body.Close()

	listResp2 := doAuth(http.MethodGet, "/api/v1/security-findings?projectId="+projData.Project.ID+"&status=open", "")
	var listData2 struct {
		Total int `json:"total"`
	}
	_ = json.NewDecoder(listResp2.Body).Decode(&listData2)
	listResp2.Body.Close()
	if listData2.Total != 1 {
		t.Fatalf("got %d open findings after resolution, want 1", listData2.Total)
	}
}
