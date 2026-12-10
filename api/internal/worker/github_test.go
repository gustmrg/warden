package worker

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"warden/api/internal/remediation"
	"warden/api/internal/store/sqlc"
)

func TestGitHubPRCreatorCreatePR(t *testing.T) {
	var gotAuth, gotPath string
	var gotBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"html_url":"https://github.com/acme/api/pull/77","number":77}`))
	}))
	defer srv.Close()

	creator := &GitHubPRCreator{
		HTTPClient: srv.Client(),
		BaseURL:    srv.URL,
	}

	res, err := creator.CreatePR(context.Background(), CreatePRInput{
		Owner: "acme",
		Repo:  "api",
		Token: "github_pat_secret1234",
		Title: "fix(deps): remediate vulnerability in lodash",
		Head:  "warden/fix-lodash-12345678",
		Base:  "main",
		Body:  "Automated fix",
		Draft: true,
	})
	if err != nil {
		t.Fatalf("CreatePR failed: %v", err)
	}
	if gotPath != "/repos/acme/api/pulls" {
		t.Fatalf("unexpected path: %q", gotPath)
	}
	if gotAuth != "Bearer github_pat_secret1234" {
		t.Fatalf("unexpected auth header: %q", gotAuth)
	}
	if gotBody["draft"] != true || gotBody["head"] != "warden/fix-lodash-12345678" || gotBody["base"] != "main" {
		t.Fatalf("unexpected request body: %+v", gotBody)
	}
	if res.URL != "https://github.com/acme/api/pull/77" || res.Number != 77 {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestGitHubPRCreatorCreatePRLargeResponse(t *testing.T) {
	largeBody := strings.Repeat("| CVE-2026-00001 | High | `pkg` | `1.0.0` -> `1.0.1` | Fixed |\n", 700)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"html_url": "https://github.com/acme/api/pull/88",
			"number":   88,
			"body":     largeBody,
		})
	}))
	defer srv.Close()

	creator := &GitHubPRCreator{
		HTTPClient: srv.Client(),
		BaseURL:    srv.URL,
	}

	res, err := creator.CreatePR(context.Background(), CreatePRInput{
		Owner: "acme",
		Repo:  "api",
		Token: "github_pat_secret1234",
		Title: "fix(deps): remediate 105 vulnerabilities",
		Head:  "warden/fix-all-deps-12345678",
		Base:  "main",
		Body:  largeBody,
	})
	if err != nil {
		t.Fatalf("CreatePR failed on large response: %v", err)
	}
	if res.URL != "https://github.com/acme/api/pull/88" || res.Number != 88 {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestGitHubPRCreatorRedactsTokenOnError(t *testing.T) {
	token := "github_pat_super_secret_token_9999"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"message":"Validation Failed","errors":[{"message":"failed with ` + token + `"}]}`))
	}))
	defer srv.Close()

	creator := &GitHubPRCreator{HTTPClient: srv.Client(), BaseURL: srv.URL}
	_, err := creator.CreatePR(context.Background(), CreatePRInput{
		Owner: "acme",
		Repo:  "api",
		Token: token,
		Title: "fix",
		Head:  "warden/fix-1",
		Base:  "main",
	})
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), token) {
		t.Fatalf("expected token to be redacted in error: %v", err)
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in error: %v", err)
	}
}

func reportJob() *remediation.ClaimedJob {
	job := sampleJob()
	job.ScopeType = sqlc.RemediationScopeTypePackage
	job.PackageKey = "npm:cross-spawn"
	job.BaseBranch = "main"
	job.Agent.Model = strPtr("gpt-6.2-astra")
	job.Findings = []remediation.ClaimedFinding{{
		AdvisoryID:   "CVE-2026-137199",
		Title:        "Command injection | via batch files",
		Severity:     sqlc.SeverityHigh,
		InKEV:        true,
		SourceURL:    strPtr("https://osv.dev/vulnerability/CVE-2026-137199"),
		PackageName:  "cross-spawn",
		Ecosystem:    "npm",
		Version:      "7.0.6",
		FixedVersion: strPtr("7.1.0"),
	}}
	return job
}

func TestBuildPRBodyWithAgentReport(t *testing.T) {
	body := BuildPRBody(reportJob(), PRBodyInput{
		Report: &AgentReport{
			Summary:  "Pins `cross-spawn` to 7.1.0 via an npm override.",
			Approach: "Upgrading electron-builder still resolved 7.0.6, so an override was used.",
			Packages: []ReportPackage{{Name: "cross-spawn", From: "7.0.6", To: "7.1.0", Status: "fixed"}},
			Files:    []ReportFile{{Path: "package.json", Summary: "Adds a cross-spawn override"}},
			Checks: []ReportCheck{
				{Command: "npm test", Result: "passed", Details: "114 passed, 1 skipped"},
				{Command: "npm run lint", Result: "failed", Details: "2 errors"},
			},
			FollowUps: []string{"Remove the override once electron-builder ships cross-spawn >= 7.1.0."},
		},
		Files: []FileStat{
			{Path: "package-lock.json", Added: 3, Deleted: 1},
			{Path: "package.json", Added: 1},
		},
		TrivyNote: "Trivy lockfile scan: `cross-spawn` now resolves to `7.1.0`.",
	})

	for _, want := range []string{
		"## Summary\n\nPins `cross-spawn` to 7.1.0 via an npm override.",
		"| [CVE-2026-137199](https://osv.dev/vulnerability/CVE-2026-137199) | High · KEV | `cross-spawn` | `7.0.6` → `7.1.0` | ✅ Fixed |",
		"## Walkthrough\n\nUpgrading electron-builder still resolved 7.0.6",
		"| `package-lock.json` | +3 −1 | — |",
		"| `package.json` | +1 −0 | Adds a cross-spawn override |",
		"| Trivy lockfile scan | ✅ `cross-spawn` now resolves to `7.1.0`. |",
		"| `npm test` | ✅ Passed · 114 passed, 1 skipped |",
		"| `npm run lint` | ❌ Failed · 2 errors |",
		"## Follow-ups\n\n- Remove the override",
		"<details>\n<summary>Run details</summary>",
		"| **Agent** | Claude Code · `claude` · `gpt-6.2-astra` |",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("PR body missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "Agent output") {
		t.Fatalf("PR body should not include raw agent output when a report exists:\n%s", body)
	}
}

func TestBuildPRBodyWithoutReportFallsBackToAgentOutput(t *testing.T) {
	body := BuildPRBody(reportJob(), PRBodyInput{
		Files:       []FileStat{{Path: "package.json", Added: 1}},
		AgentOutput: "Upgraded cross-spawn.\n```\nnpm test ok\n```",
	})
	for _, want := range []string{
		"The coding agent did not write a structured report",
		"| [CVE-2026-137199](https://osv.dev/vulnerability/CVE-2026-137199) | High · KEV | `cross-spawn` | `7.0.6` → — | — |",
		"| `package.json` | +1 −0 | — |",
		"<summary>Agent output</summary>",
		"~~~~text\nUpgraded cross-spawn.",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("PR body missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "## Verification") || strings.Contains(body, "## Walkthrough") {
		t.Fatalf("PR body should omit empty sections:\n%s", body)
	}
}

func TestReadAgentReportRemovesFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, remediation.ReportFileName)

	if err := os.WriteFile(path, []byte(`{"summary":"ok","packages":[{"name":"x","status":"FIXED"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	report, err := ReadAgentReport(dir)
	if err != nil || report == nil || report.Summary != "ok" || report.Packages[0].Status != "fixed" {
		t.Fatalf("ReadAgentReport = (%+v, %v)", report, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("expected report file to be removed after reading")
	}

	if err := os.WriteFile(path, []byte(`{not json`), 0o644); err != nil {
		t.Fatal(err)
	}
	if report, err := ReadAgentReport(dir); err == nil || report != nil {
		t.Fatalf("expected error for invalid JSON, got (%+v, %v)", report, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("expected invalid report file to be removed so it is never committed")
	}

	if report, err := ReadAgentReport(dir); err != nil || report != nil {
		t.Fatalf("missing report should return (nil, nil), got (%+v, %v)", report, err)
	}
}

func TestGitHubPRCreatorResolveCommitIdentity(t *testing.T) {
	cases := []struct {
		name     string
		response string
		want     CommitIdentity
	}{
		{"uses profile name", `{"login":"octocat","id":583231,"name":"Octo Cat"}`, CommitIdentity{Name: "Octo Cat", Email: "583231+octocat@users.noreply.github.com"}},
		{"falls back to login", `{"login":"octocat","id":583231,"name":null}`, CommitIdentity{Name: "octocat", Email: "583231+octocat@users.noreply.github.com"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotAuth, gotPath string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotAuth = r.Header.Get("Authorization")
				gotPath = r.URL.Path
				_, _ = w.Write([]byte(tc.response))
			}))
			defer srv.Close()

			creator := &GitHubPRCreator{HTTPClient: srv.Client(), BaseURL: srv.URL}
			got, err := creator.ResolveCommitIdentity(context.Background(), "github_pat_owner")
			if err != nil {
				t.Fatalf("ResolveCommitIdentity failed: %v", err)
			}
			if gotPath != "/user" || gotAuth != "Bearer github_pat_owner" {
				t.Fatalf("unexpected request: path=%q auth=%q", gotPath, gotAuth)
			}
			if got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestGitHubPRCreatorResolveCommitIdentityRedactsTokenOnError(t *testing.T) {
	token := "github_pat_identity_secret_4242"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"message":"Bad credentials for ` + token + `"}`))
	}))
	defer srv.Close()

	creator := &GitHubPRCreator{HTTPClient: srv.Client(), BaseURL: srv.URL}
	_, err := creator.ResolveCommitIdentity(context.Background(), token)
	if err == nil || strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected redacted 401 error, got %v", err)
	}
}
