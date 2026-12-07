package remediation

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"golang.org/x/text/unicode/norm"

	"warden/api/internal/store/sqlc"
)

// FindingContext holds the enriched vulnerability metadata used to build an agent prompt.
type FindingContext struct {
	FindingID    uuid.UUID
	ProjectName  string
	RepoRef      *string
	PackageKey   string
	PackageName  string
	Ecosystem    string
	Version      string
	FixedVersion *string
	Direct       bool
	Dev          bool
	IntroducedBy *string
	ManifestPath string
	AdvisoryID   string
	Aliases      []string
	Title        string
	Summary      string
	Severity     sqlc.Severity
	CVSSScore    *float32
	EPSS         *float32
	InKEV        bool
	DueAt        *time.Time
	SourceURL    *string
}

var githubSegmentRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// ParseGitHubOwnerRepo extracts owner and repo strictly for github.com HTTPS URLs.
func ParseGitHubOwnerRepo(repoURL string) (string, string, bool) {
	u, err := url.Parse(strings.TrimSpace(repoURL))
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Hostname(), "github.com") {
		return "", "", false
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", "", false
	}
	path := strings.Trim(u.Path, "/")
	path = strings.TrimSuffix(path, ".git")
	parts := strings.Split(path, "/")
	if len(parts) != 2 {
		return "", "", false
	}
	owner, repo := parts[0], parts[1]
	if !githubSegmentRe.MatchString(owner) || !githubSegmentRe.MatchString(repo) {
		return "", "", false
	}
	if owner == "." || owner == ".." || repo == "." || repo == ".." {
		return "", "", false
	}
	return owner, repo, true
}

// SlugifySegment normalizes an org, group, project, or package name into a safe path/branch slug.
func SlugifySegment(raw string) string {
	var b strings.Builder
	lastDash := false
	// NFD splits "ç" into "c" plus a combining mark, which is dropped so accents transliterate instead of becoming dashes.
	for _, r := range norm.NFD.String(strings.ToLower(strings.TrimSpace(raw))) {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "item"
	}
	if len(out) > 48 {
		out = strings.TrimRight(out[:48], "-")
	}
	return out
}

// BuildBranchName creates a deterministic, Git-ref-safe branch name for a remediation run.
func BuildBranchName(prefix, pkgName string, runID uuid.UUID) string {
	p := strings.TrimSpace(prefix)
	if p == "" {
		p = "warden/fix-"
	}
	slug := SlugifySegment(pkgName)
	if len(slug) > 36 {
		slug = strings.TrimRight(slug[:36], "-")
	}
	shortID := strings.ReplaceAll(runID.String(), "-", "")
	if len(shortID) > 8 {
		shortID = shortID[:8]
	}
	sep := ""
	if !strings.HasSuffix(p, "/") && !strings.HasSuffix(p, "-") && !strings.HasSuffix(p, "_") {
		sep = "-"
	}
	return p + sep + slug + "-" + shortID
}

func HasFixVersion(fix *string) bool {
	if fix == nil {
		return false
	}
	v := strings.TrimSpace(*fix)
	return v != "" && !strings.EqualFold(v, "no fix")
}

func BuildUpgradeCommand(eco, pkg string, fix *string, direct, dev bool, manifest string) string {
	if !direct || !HasFixVersion(fix) {
		return ""
	}
	e := strings.ToLower(strings.TrimSpace(eco))
	m := strings.ToLower(strings.TrimSpace(manifest))
	f := strings.TrimSpace(*fix)

	switch e {
	case "npm":
		if strings.Contains(m, "pnpm") {
			return fmt.Sprintf("pnpm up %s@%s", pkg, f)
		}
		if strings.Contains(m, "yarn") {
			return fmt.Sprintf("yarn up %s@%s", pkg, f)
		}
		if dev {
			return fmt.Sprintf("npm install -D %s@%s", pkg, f)
		}
		return fmt.Sprintf("npm install %s@%s", pkg, f)
	case "pypi":
		if strings.Contains(m, "uv.lock") {
			return fmt.Sprintf(`uv add "%s>=%s"`, pkg, f)
		}
		if strings.Contains(m, "poetry.lock") {
			return fmt.Sprintf(`poetry add "%s@>=%s"`, pkg, f)
		}
		return fmt.Sprintf(`pip install "%s>=%s"`, pkg, f)
	case "go":
		ver := f
		if !strings.HasPrefix(ver, "v") {
			ver = "v" + ver
		}
		return fmt.Sprintf("go get %s@%s && go mod tidy", pkg, ver)
	case "nuget":
		return fmt.Sprintf("dotnet add package %s --version %s", pkg, f)
	case "crates.io", "cargo":
		return fmt.Sprintf("cargo update -p %s --precise %s", pkg, f)
	case "rubygems":
		return fmt.Sprintf("bundle update %s", pkg)
	case "packagist":
		return fmt.Sprintf("composer require %s:^%s", pkg, f)
	default:
		return ""
	}
}

func severityLabel(sev sqlc.Severity) string {
	switch sev {
	case sqlc.SeverityCritical:
		return "Critical"
	case sqlc.SeverityHigh:
		return "High"
	case sqlc.SeverityMedium:
		return "Medium"
	case sqlc.SeverityLow:
		return "Low"
	default:
		return "Unknown"
	}
}

func trimSummary(text string, maxChars int) string {
	clean := strings.TrimSpace(text)
	runes := []rune(clean)
	if len(runes) <= maxChars {
		return clean
	}
	return strings.TrimRightFunc(string(runes[:maxChars]), unicode.IsSpace) + "…"
}

func formatRiskLine(f FindingContext) string {
	parts := []string{fmt.Sprintf("Severity: %s", severityLabel(f.Severity))}
	if f.CVSSScore != nil {
		parts = append(parts, fmt.Sprintf("CVSS %.1f", *f.CVSSScore))
	}
	epss := float32(0)
	if f.EPSS != nil {
		epss = *f.EPSS
	}
	parts = append(parts, fmt.Sprintf("EPSS %.1f%% (30d)", epss*100))
	if f.InKEV {
		parts = append(parts, "CISA KEV (active exploitation)")
	}
	return strings.Join(parts, " · ")
}

func formatDependencyLine(direct bool, via *string, dev bool) string {
	scope := "Production"
	if dev {
		scope = "devDependency"
	}
	if direct {
		return fmt.Sprintf("Direct (%s)", scope)
	}
	if via != nil && strings.TrimSpace(*via) != "" {
		return fmt.Sprintf("Transitive via `%s` (%s)", strings.TrimSpace(*via), scope)
	}
	return fmt.Sprintf("Transitive (%s)", scope)
}

func manifestLabel(path string) string {
	if strings.TrimSpace(path) == "" {
		return "repository manifest"
	}
	return strings.TrimSpace(path)
}

func buildRemediationSteps(eco, pkg, ver string, fix *string, direct bool, via *string, manifest, projectName, advLabel string) []string {
	m := manifestLabel(manifest)
	if !HasFixVersion(fix) {
		return []string{
			fmt.Sprintf("1. There is currently **no upstream fixed version** for %s in `%s@%s`.", advLabel, pkg, ver),
			fmt.Sprintf("2. Search this repository (`%s`) to determine whether the vulnerable code path or API described in the advisory is reachable.", projectName),
			fmt.Sprintf("3. If **reachable**, implement a safe mitigation (workaround, input validation, configuration hardening, or replacing `%s`) and run tests/build.", pkg),
			"4. If **not reachable**, make no unnecessary file edits and provide a concise technical justification citing the inspected files and call sites.",
		}
	}

	target := strings.TrimSpace(*fix)
	if direct {
		return []string{
			fmt.Sprintf("1. Inspect `%s` and upgrade `%s` from `%s` to `%s` (or the latest compatible version >= `%s`).", m, pkg, ver, target, target),
			fmt.Sprintf("2. Check for breaking changes between `%s` and `%s` and adapt any affected code in this repository.", ver, target),
			"3. Update the lockfile and run the project's typecheck, build, and test suite.",
			fmt.Sprintf("4. Verify in the lockfile that `%s` resolves to `>= %s` and summarize the changes made.", pkg, target),
		}
	}

	ecoHint := "an ecosystem-appropriate version constraint / override"
	switch strings.ToLower(strings.TrimSpace(eco)) {
	case "npm":
		ecoHint = "`overrides` (npm/pnpm) or `resolutions` (yarn)"
	case "go":
		ecoHint = "`go get` / `replace` in `go.mod`"
	case "nuget":
		ecoHint = "an explicit `<PackageReference>` pin"
	}

	parentStep := fmt.Sprintf("2. First check which direct dependency pulls in `%s@%s` and whether upgrading that parent resolves `%s` to `>= %s`.", pkg, ver, pkg, target)
	if via != nil && strings.TrimSpace(*via) != "" {
		parentStep = fmt.Sprintf("2. First check whether upgrading the parent dependency `%s` pulls in `%s >= %s` cleanly.", strings.TrimSpace(*via), pkg, target)
	}

	introVia := ""
	if via != nil && strings.TrimSpace(*via) != "" {
		introVia = fmt.Sprintf(" introduced by `%s`", strings.TrimSpace(*via))
	}

	return []string{
		fmt.Sprintf("1. Inspect the dependency tree around `%s` — `%s@%s` is a **transitive** dependency%s.", m, pkg, ver, introVia),
		parentStep,
		fmt.Sprintf("3. If no compatible parent update exists yet, pin `%s` to `>= %s` using %s.", pkg, target, ecoHint),
		fmt.Sprintf("4. Regenerate the lockfile, run typecheck/build/tests to rule out regressions, and confirm in the lockfile that no vulnerable version of `%s` remains.", pkg),
	}
}

// ReportFileName is the structured report the agent writes at the worktree root. The worker
// reads it to build the pull request description and deletes it before committing.
const ReportFileName = ".warden-report.json"

func automationGuidelines(scope string) []string {
	return []string{
		"",
		"## Automation guidelines",
		"- You are running inside an isolated Git worktree prepared by Warden on a dedicated remediation branch.",
		fmt.Sprintf("- Keep changes minimal and scoped strictly to %s; do not modify unrelated files or CI workflow permissions.", scope),
		"- Do **not** run `git commit` or `git push`, and do not create a pull request yourself. Leave your changes uncommitted in the working tree — Warden verifies them, commits them with its own identity, pushes the branch, and opens the PR automatically.",
		"- On slow or loaded machines, prefer targeted checks (tests related to the changed dependencies, typecheck, build) over repeatedly rerunning a long full test suite.",
		"- If a test fails with a timeout but passes when run alone, treat it as environmental: record it in `checks` as `failed` with details and finish instead of retrying the full suite.",
		"",
		"## Report",
		fmt.Sprintf("Before you finish, write `%s` at the repository root. Warden reads it to write the pull request description and deletes it before committing. Use valid JSON with this shape, in English:", ReportFileName),
		"",
		"```json",
		"{",
		`  "summary": "One or two sentences on what changed and why.",`,
		`  "approach": "How you fixed it, including alternatives you tried and rejected.",`,
		`  "packages": [{"name": "package-name", "from": "1.0.0", "to": "1.0.1", "status": "fixed", "note": "Optional, required when not fixed."}],`,
		`  "files": [{"path": "package.json", "summary": "What changed in this file."}],`,
		`  "checks": [{"command": "npm test", "result": "passed", "details": "Optional, such as test counts or the failure."}],`,
		`  "followUps": ["Optional work left for a human, such as removing a temporary override."]`,
		"}",
		"```",
		"",
		"- `packages[].status` is `fixed`, `not_fixed`, or `not_applicable`. List every package from this task.",
		"- `checks[].result` is `passed`, `failed`, or `skipped`. List every typecheck, build, test, or lockfile command you ran.",
		"- End your response with the same short summary.",
	}
}

// TimeBudgetSection tells the agent the run's effective time limit. The worker appends it at run
// time because the limit is resolved at claim time, after the prompt snapshot is stored.
func TimeBudgetSection(timeoutSeconds int32) string {
	minutes := max(timeoutSeconds/60, 1)
	unit := "minutes"
	if minutes == 1 {
		unit = "minute"
	}
	return strings.Join([]string{
		"",
		"## Time budget",
		fmt.Sprintf("- You have %d %s in total. After that, Warden stops you and discards all of your work.", minutes, unit),
		fmt.Sprintf("- Leave enough time to write `%s` before the limit.", ReportFileName),
		"- If a verification step would not fit in the remaining time, skip or narrow it and record that in `checks`.",
	}, "\n")
}

// BuildFindingPrompt renders the remediation prompt for a single finding.
func BuildFindingPrompt(f FindingContext) string {
	fixLabel := "No fixed version available"
	if HasFixVersion(f.FixedVersion) {
		fixLabel = strings.TrimSpace(*f.FixedVersion)
	}

	aliases := make([]string, 0, len(f.Aliases))
	for _, a := range f.Aliases {
		if a != "" && a != f.AdvisoryID {
			aliases = append(aliases, a)
		}
	}
	aliasText := ""
	if len(aliases) > 0 {
		aliasText = fmt.Sprintf(" (aliases: %s)", strings.Join(aliases, ", "))
	}

	repoSuffix := ""
	if f.RepoRef != nil && strings.TrimSpace(*f.RepoRef) != "" {
		repoSuffix = fmt.Sprintf(" (%s)", strings.TrimSpace(*f.RepoRef))
	}

	header := fmt.Sprintf("Investigate reachability and mitigation for the following vulnerability (no upstream fix yet) reported by Warden in `%s`:", f.ProjectName)
	if HasFixVersion(f.FixedVersion) {
		header = fmt.Sprintf("Remediate the following dependency vulnerability reported by Warden in `%s`:", f.ProjectName)
	}

	lines := []string{
		header,
		"",
		"## Context",
		fmt.Sprintf("- **Project:** %s%s", f.ProjectName, repoSuffix),
		fmt.Sprintf("- **Package:** `%s` (%s)", f.PackageName, f.Ecosystem),
		fmt.Sprintf("- **Installed version:** `%s`", f.Version),
		fmt.Sprintf("- **Target fixed version:** `%s`", fixLabel),
		fmt.Sprintf("- **Dependency:** %s", formatDependencyLine(f.Direct, f.IntroducedBy, f.Dev)),
		fmt.Sprintf("- **Manifest:** `%s`", manifestLabel(f.ManifestPath)),
		fmt.Sprintf("- **Advisory:** %s%s — %s", f.AdvisoryID, aliasText, strings.TrimSpace(f.Title)),
		fmt.Sprintf("- **Risk:** %s", formatRiskLine(f)),
	}
	if f.DueAt != nil {
		lines = append(lines, fmt.Sprintf("- **SLA due date:** %s", f.DueAt.UTC().Format("2006-01-02")))
	}
	if f.SourceURL != nil && strings.TrimSpace(*f.SourceURL) != "" {
		lines = append(lines, fmt.Sprintf("- **Reference:** %s", strings.TrimSpace(*f.SourceURL)))
	}
	if cmd := BuildUpgradeCommand(f.Ecosystem, f.PackageName, f.FixedVersion, f.Direct, f.Dev, f.ManifestPath); cmd != "" {
		lines = append(lines, fmt.Sprintf("- **Suggested command:** `%s`", cmd))
	}

	summary := strings.TrimSpace(f.Summary)
	if summary == "" {
		summary = strings.TrimSpace(f.Title)
	}
	if summary == "" {
		summary = "No detailed description provided by the source."
	}

	lines = append(lines, "", "## Advisory summary", trimSummary(summary, 1200), "", "## Instructions")
	lines = append(lines, buildRemediationSteps(
		f.Ecosystem,
		f.PackageName,
		f.Version,
		f.FixedVersion,
		f.Direct,
		f.IntroducedBy,
		f.ManifestPath,
		f.ProjectName,
		f.AdvisoryID,
	)...)
	lines = append(lines, automationGuidelines("this vulnerability fix")...)

	return strings.Join(lines, "\n")
}

// compareNumericVersion compares dot-separated version strings with numeric segment awareness.
func compareNumericVersion(a, b string) int {
	pa := strings.Split(strings.TrimPrefix(a, "v"), ".")
	pb := strings.Split(strings.TrimPrefix(b, "v"), ".")
	n := max(len(pa), len(pb))
	for i := 0; i < n; i++ {
		var sa, sb string
		if i < len(pa) {
			sa = pa[i]
		}
		if i < len(pb) {
			sb = pb[i]
		}
		if sa == sb {
			continue
		}
		na, erra := strconv.Atoi(sa)
		nb, errb := strconv.Atoi(sb)
		if erra == nil && errb == nil {
			if na < nb {
				return -1
			}
			return 1
		}
		return strings.Compare(sa, sb)
	}
	return strings.Compare(a, b)
}

// RecommendedFixVersion picks the highest fixed version across findings in the same package group.
func RecommendedFixVersion(findings []FindingContext) *string {
	fixes := make([]string, 0, len(findings))
	for _, f := range findings {
		if HasFixVersion(f.FixedVersion) {
			fixes = append(fixes, strings.TrimSpace(*f.FixedVersion))
		}
	}
	if len(fixes) == 0 {
		return nil
	}
	slices.SortFunc(fixes, compareNumericVersion)
	best := fixes[len(fixes)-1]
	return &best
}

// BuildPackagePrompt renders a single remediation prompt covering all open findings for one package.
func BuildPackagePrompt(projectName string, repoRef *string, findings []FindingContext) string {
	if len(findings) == 0 {
		return ""
	}
	if len(findings) == 1 {
		return BuildFindingPrompt(findings[0])
	}

	primary := findings[0]
	recFix := RecommendedFixVersion(findings)
	fixLabel := "No fixed version available"
	if recFix != nil {
		fixLabel = *recFix
	}

	allDev := true
	anyDirect := false
	for _, f := range findings {
		if !f.Dev {
			allDev = false
		}
		if f.Direct {
			anyDirect = true
		}
	}

	repoSuffix := ""
	if repoRef != nil && strings.TrimSpace(*repoRef) != "" {
		repoSuffix = fmt.Sprintf(" (%s)", strings.TrimSpace(*repoRef))
	}

	header := fmt.Sprintf("Investigate reachability and mitigation for %d open vulnerabilities in `%s` (no upstream fix) in `%s`:", len(findings), primary.PackageName, projectName)
	if recFix != nil {
		header = fmt.Sprintf("Remediate all %d open vulnerabilities in `%s` for `%s` in a single upgrade:", len(findings), primary.PackageName, projectName)
	}

	lines := []string{
		header,
		"",
		"## Context",
		fmt.Sprintf("- **Project:** %s%s", projectName, repoSuffix),
		fmt.Sprintf("- **Package:** `%s` (%s)", primary.PackageName, primary.Ecosystem),
		fmt.Sprintf("- **Installed version:** `%s`", primary.Version),
		fmt.Sprintf("- **Recommended target version:** `%s`", fixLabel),
		fmt.Sprintf("- **Dependency:** %s", formatDependencyLine(anyDirect, primary.IntroducedBy, allDev)),
		fmt.Sprintf("- **Manifest:** `%s`", manifestLabel(primary.ManifestPath)),
	}
	if cmd := BuildUpgradeCommand(primary.Ecosystem, primary.PackageName, recFix, anyDirect, allDev, primary.ManifestPath); cmd != "" {
		lines = append(lines, fmt.Sprintf("- **Suggested command:** `%s`", cmd))
	}

	lines = append(lines, "", fmt.Sprintf("## Advisories (%d)", len(findings)))
	advIDs := make([]string, 0, len(findings))
	for _, f := range findings {
		advIDs = append(advIDs, f.AdvisoryID)
		kev := ""
		if f.InKEV {
			kev = " [KEV]"
		}
		epss := float32(0)
		if f.EPSS != nil {
			epss = *f.EPSS
		}
		fixNote := "no fix"
		if HasFixVersion(f.FixedVersion) {
			fixNote = "fix >= " + strings.TrimSpace(*f.FixedVersion)
		}
		lines = append(lines, fmt.Sprintf("- **%s**%s (%s, EPSS %.1f%%, %s): %s", f.AdvisoryID, kev, severityLabel(f.Severity), epss*100, fixNote, strings.TrimSpace(f.Title)))
	}

	lines = append(lines, "", "## Instructions")
	lines = append(lines, buildRemediationSteps(
		primary.Ecosystem,
		primary.PackageName,
		primary.Version,
		recFix,
		anyDirect,
		primary.IntroducedBy,
		primary.ManifestPath,
		projectName,
		fmt.Sprintf("%d advisories (%s)", len(findings), strings.Join(advIDs, ", ")),
	)...)
	lines = append(lines, automationGuidelines("this vulnerability fix")...)

	return strings.Join(lines, "\n")
}

// BuildProjectPrompt renders one remediation prompt covering every open finding in a project,
// grouped by package in the priority order of the input findings.
func BuildProjectPrompt(projectName string, repoRef *string, findings []FindingContext) string {
	var order []string
	byPkg := make(map[string][]FindingContext)
	for _, f := range findings {
		if _, seen := byPkg[f.PackageKey]; !seen {
			order = append(order, f.PackageKey)
		}
		byPkg[f.PackageKey] = append(byPkg[f.PackageKey], f)
	}
	if len(order) == 0 {
		return ""
	}
	if len(order) == 1 {
		return BuildPackagePrompt(projectName, repoRef, findings)
	}

	repoSuffix := ""
	if repoRef != nil && strings.TrimSpace(*repoRef) != "" {
		repoSuffix = fmt.Sprintf(" (%s)", strings.TrimSpace(*repoRef))
	}

	lines := []string{
		fmt.Sprintf("Remediate all %d open dependency vulnerabilities across %d packages reported by Warden in `%s`, in a single change set:", len(findings), len(order), projectName),
		"",
		"## Context",
		fmt.Sprintf("- **Project:** %s%s", projectName, repoSuffix),
		"- Packages are listed in priority order (CISA KEV, severity, EPSS). Work through them in this order.",
	}

	for i, key := range order {
		group := byPkg[key]
		primary := group[0]
		recFix := RecommendedFixVersion(group)
		fixLabel := "no fixed version available"
		if recFix != nil {
			fixLabel = "`" + *recFix + "`"
		}
		allDev := true
		anyDirect := false
		for _, f := range group {
			allDev = allDev && f.Dev
			anyDirect = anyDirect || f.Direct
		}

		lines = append(lines,
			"",
			fmt.Sprintf("### %d. `%s` (%s)", i+1, primary.PackageName, primary.Ecosystem),
			fmt.Sprintf("- **Installed version:** `%s` → **target:** %s", primary.Version, fixLabel),
			fmt.Sprintf("- **Dependency:** %s", formatDependencyLine(anyDirect, primary.IntroducedBy, allDev)),
			fmt.Sprintf("- **Manifest:** `%s`", manifestLabel(primary.ManifestPath)),
		)
		if cmd := BuildUpgradeCommand(primary.Ecosystem, primary.PackageName, recFix, anyDirect, allDev, primary.ManifestPath); cmd != "" {
			lines = append(lines, fmt.Sprintf("- **Suggested command:** `%s`", cmd))
		}
		for _, f := range group {
			kev := ""
			if f.InKEV {
				kev = " [KEV]"
			}
			lines = append(lines, fmt.Sprintf("- **%s**%s (%s): %s", f.AdvisoryID, kev, severityLabel(f.Severity), strings.TrimSpace(f.Title)))
		}
	}

	lines = append(lines,
		"",
		"## Instructions",
		"1. For each package with a target version: upgrade direct dependencies to the target (or the latest compatible version above it). For transitive dependencies, prefer upgrading the parent dependency; pin or override the package only when no compatible parent update exists.",
		"2. For packages with no fixed version, check whether the vulnerable code path is reachable. Edit files only when a mitigation is needed.",
		"3. Regenerate lockfiles once all upgrades are applied, then run the project's typecheck, build, and test suite.",
		"4. If an upgrade causes breaking changes you cannot resolve safely, revert that package's change, keep the others, and explain why in your summary.",
		"5. In your summary, list each package with its final resolved version or the reason it was skipped.",
	)
	lines = append(lines, automationGuidelines("these vulnerability fixes")...)

	return strings.Join(lines, "\n")
}
