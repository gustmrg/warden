package remediation

import (
	"strings"
	"testing"

	"github.com/google/uuid"

	"warden/api/internal/store/sqlc"
)

func strPtr(s string) *string   { return &s }
func f32Ptr(v float32) *float32 { return &v }

func TestParseGitHubOwnerRepo(t *testing.T) {
	owner, repo, ok := ParseGitHubOwnerRepo("https://github.com/acme/web-app.git")
	if !ok || owner != "acme" || repo != "web-app" {
		t.Fatalf("got (%q, %q, %v), want (acme, web-app, true)", owner, repo, ok)
	}

	owner, repo, ok = ParseGitHubOwnerRepo("https://github.com/acme/web-app/")
	if !ok || owner != "acme" || repo != "web-app" {
		t.Fatalf("got (%q, %q, %v), want (acme, web-app, true)", owner, repo, ok)
	}

	for _, bad := range []string{
		"https://gitlab.com/acme/web-app",
		"http://github.com/acme/web-app",
		"https://github.com/acme/web-app/extra",
		"https://github.com/acme/web-app?foo=bar",
		"https://github.com/../etc",
	} {
		if _, _, ok := ParseGitHubOwnerRepo(bad); ok {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
}

func TestBuildBranchNameAndSlugify(t *testing.T) {
	id := uuid.MustParse("9b89d55a-1111-2222-3333-444444444444")
	got := BuildBranchName("warden/fix-", "@types/node", id)
	if got != "warden/fix-types-node-9b89d55a" {
		t.Fatalf("unexpected branch name: %q", got)
	}

	gotCustom := BuildBranchName("sec", "lodash", id)
	if gotCustom != "sec-lodash-9b89d55a" {
		t.Fatalf("unexpected custom branch name: %q", gotCustom)
	}

	if slug := SlugifySegment("  Acme Corp / Payments! "); slug != "acme-corp-payments" {
		t.Fatalf("unexpected slug: %q", slug)
	}
	if slug := SlugifySegment("Organização Padrão"); slug != "organizacao-padrao" {
		t.Fatalf("accented slug = %q, want organizacao-padrao", slug)
	}
}

func TestRecommendedFixVersion(t *testing.T) {
	got := RecommendedFixVersion([]FindingContext{
		{FixedVersion: strPtr("4.17.9")},
		{FixedVersion: strPtr("4.17.21")},
		{FixedVersion: strPtr("4.17.12")},
		{FixedVersion: nil},
	})
	if got == nil || *got != "4.17.21" {
		t.Fatalf("expected 4.17.21, got %v", got)
	}
}

func TestBuildFindingPromptDirectAndTransitive(t *testing.T) {
	directPrompt := BuildFindingPrompt(FindingContext{
		ProjectName:  "billing-api",
		RepoRef:      strPtr("acme/billing-api"),
		PackageName:  "lodash",
		Ecosystem:    "npm",
		Version:      "4.17.19",
		FixedVersion: strPtr("4.17.21"),
		Direct:       true,
		Dev:          false,
		ManifestPath: "pnpm-lock.yaml",
		AdvisoryID:   "CVE-2026-9999",
		Aliases:      []string{"GHSA-test-1", "CVE-2026-9999"},
		Title:        "Prototype pollution in lodash",
		Summary:      "Allows prototype pollution via zipObjectDeep.",
		Severity:     sqlc.SeverityCritical,
		CVSSScore:    f32Ptr(9.8),
		EPSS:         f32Ptr(0.42),
		InKEV:        true,
	})

	for _, want := range []string{
		"billing-api",
		"pnpm up lodash@4.17.21",
		"CISA KEV (active exploitation)",
		"aliases: GHSA-test-1",
		"Do **not** run `git commit` or `git push`",
		"write `.warden-report.json` at the repository root",
		`"status": "fixed"`,
	} {
		if !strings.Contains(directPrompt, want) {
			t.Fatalf("direct prompt missing %q:\n%s", want, directPrompt)
		}
	}

	transPrompt := BuildPackagePrompt("billing-api", strPtr("acme/billing-api"), []FindingContext{
		{
			ProjectName:  "billing-api",
			PackageName:  "lodash",
			Ecosystem:    "npm",
			Version:      "4.17.19",
			FixedVersion: strPtr("4.17.20"),
			Direct:       false,
			IntroducedBy: strPtr("express@4.18.0"),
			ManifestPath: "package-lock.json",
			AdvisoryID:   "CVE-2026-1001",
			Title:        "Issue one",
			Severity:     sqlc.SeverityHigh,
		},
		{
			ProjectName:  "billing-api",
			PackageName:  "lodash",
			Ecosystem:    "npm",
			Version:      "4.17.19",
			FixedVersion: strPtr("4.17.21"),
			Direct:       false,
			IntroducedBy: strPtr("express@4.18.0"),
			ManifestPath: "package-lock.json",
			AdvisoryID:   "CVE-2026-1002",
			Title:        "Issue two",
			Severity:     sqlc.SeverityCritical,
			InKEV:        true,
		},
	})

	for _, want := range []string{
		"all 2 open vulnerabilities",
		"Recommended target version:** `4.17.21`",
		"introduced by `express@4.18.0`",
		"CVE-2026-1001",
		"CVE-2026-1002",
	} {
		if !strings.Contains(transPrompt, want) {
			t.Fatalf("package prompt missing %q:\n%s", want, transPrompt)
		}
	}
}

func TestBuildProjectPromptGroupsPackagesInPriorityOrder(t *testing.T) {
	prompt := BuildProjectPrompt("billing-api", strPtr("acme/billing-api"), []FindingContext{
		{PackageKey: "npm:lodash", PackageName: "lodash", Ecosystem: "npm", Version: "4.17.19", FixedVersion: strPtr("4.17.21"), Direct: true, ManifestPath: "pnpm-lock.yaml", AdvisoryID: "CVE-2026-1002", Severity: sqlc.SeverityCritical, InKEV: true},
		{PackageKey: "npm:axios", PackageName: "axios", Ecosystem: "npm", Version: "1.6.0", FixedVersion: strPtr("1.7.4"), IntroducedBy: strPtr("sdk@2.0.0"), AdvisoryID: "CVE-2026-2001", Severity: sqlc.SeverityHigh},
		{PackageKey: "npm:lodash", PackageName: "lodash", Ecosystem: "npm", Version: "4.17.19", FixedVersion: strPtr("4.17.20"), Direct: true, ManifestPath: "pnpm-lock.yaml", AdvisoryID: "CVE-2026-1001", Severity: sqlc.SeverityMedium},
		{PackageKey: "npm:minimist", PackageName: "minimist", Ecosystem: "npm", Version: "1.2.5", AdvisoryID: "CVE-2026-3001", Severity: sqlc.SeverityLow},
	})

	for _, want := range []string{
		"all 4 open dependency vulnerabilities across 3 packages",
		"### 1. `lodash` (npm)",
		"`4.17.19` → **target:** `4.17.21`",
		"`pnpm up lodash@4.17.21`",
		"### 2. `axios` (npm)",
		"Transitive via `sdk@2.0.0`",
		"### 3. `minimist` (npm)",
		"**target:** no fixed version available",
		"scoped strictly to these vulnerability fixes",
		"passes when run alone, treat it as environmental",
	} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("project prompt missing %q:\n%s", want, prompt)
		}
	}
	if strings.Count(prompt, "`lodash` (npm)") != 1 {
		t.Fatalf("expected lodash findings grouped under one package section:\n%s", prompt)
	}
}

func TestTimeBudgetSection(t *testing.T) {
	for _, tc := range []struct {
		seconds int32
		want    string
	}{
		{2700, "You have 45 minutes in total"},
		{90, "You have 1 minute in total"},
		{30, "You have 1 minute in total"},
	} {
		if got := TimeBudgetSection(tc.seconds); !strings.Contains(got, tc.want) {
			t.Fatalf("TimeBudgetSection(%d) missing %q:\n%s", tc.seconds, tc.want, got)
		}
	}
}
