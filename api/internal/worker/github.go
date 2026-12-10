package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"warden/api/internal/remediation"
	"warden/api/internal/store/sqlc"
)

const (
	defaultGitHubAPIBaseURL = "https://api.github.com"
	// GitHub echoes the full PR body (up to 65,536 chars) plus repository metadata in the create-PR response.
	maxGitHubPRResponseBytes = 1 << 20
)

type CreatePRInput struct {
	Owner string
	Repo  string
	Token string
	Title string
	Head  string
	Base  string
	Body  string
	Draft bool
}

type PRResult struct {
	URL    string
	Number int32
}

// CommitIdentity is the Git author and committer used for remediation commits.
type CommitIdentity struct {
	Name  string
	Email string
}

type PRCreator interface {
	// ResolveCommitIdentity returns the identity of the token owner, so commits are attributed
	// to the same GitHub account that opens the pull request.
	ResolveCommitIdentity(ctx context.Context, token string) (CommitIdentity, error)
	CreatePR(ctx context.Context, in CreatePRInput) (PRResult, error)
}

type GitHubPRCreator struct {
	HTTPClient *http.Client
	BaseURL    string
}

func NewGitHubPRCreator(httpClient *http.Client) *GitHubPRCreator {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &GitHubPRCreator{
		HTTPClient: httpClient,
		BaseURL:    defaultGitHubAPIBaseURL,
	}
}

func (c *GitHubPRCreator) apiBaseURL() string {
	if baseURL := strings.TrimRight(c.BaseURL, "/"); baseURL != "" {
		return baseURL
	}
	return defaultGitHubAPIBaseURL
}

func (c *GitHubPRCreator) client() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func setGitHubHeaders(req *http.Request, token string) {
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "warden-worker")
}

func (c *GitHubPRCreator) ResolveCommitIdentity(ctx context.Context, token string) (CommitIdentity, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.apiBaseURL()+"/user", nil)
	if err != nil {
		return CommitIdentity{}, err
	}
	setGitHubHeaders(req, token)

	resp, err := c.client().Do(req)
	if err != nil {
		return CommitIdentity{}, fmt.Errorf("github get user request: %s", SanitizeToken(err.Error(), token))
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	if resp.StatusCode != http.StatusOK {
		return CommitIdentity{}, fmt.Errorf("github API returned %d resolving the token owner: %s",
			resp.StatusCode, SanitizeToken(strings.TrimSpace(string(respBody)), token))
	}

	var user struct {
		Login string  `json:"login"`
		ID    int64   `json:"id"`
		Name  *string `json:"name"`
	}
	if err := json.Unmarshal(respBody, &user); err != nil {
		return CommitIdentity{}, fmt.Errorf("decode github user response: %w", err)
	}
	if user.Login == "" || user.ID == 0 {
		return CommitIdentity{}, fmt.Errorf("github user response missing login or id")
	}

	name := user.Login
	if user.Name != nil && strings.TrimSpace(*user.Name) != "" {
		name = strings.TrimSpace(*user.Name)
	}
	// The ID-based noreply address links the commit to the account without exposing a private email.
	return CommitIdentity{
		Name:  name,
		Email: fmt.Sprintf("%d+%s@users.noreply.github.com", user.ID, user.Login),
	}, nil
}

func (c *GitHubPRCreator) CreatePR(ctx context.Context, in CreatePRInput) (PRResult, error) {
	endpoint := fmt.Sprintf("%s/repos/%s/%s/pulls", c.apiBaseURL(), in.Owner, in.Repo)

	payload := map[string]any{
		"title": in.Title,
		"head":  in.Head,
		"base":  in.Base,
		"body":  in.Body,
		"draft": in.Draft,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return PRResult{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return PRResult{}, err
	}
	setGitHubHeaders(req, in.Token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.client().Do(req)
	if err != nil {
		return PRResult{}, fmt.Errorf("github create PR request: %s", SanitizeToken(err.Error(), in.Token))
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxGitHubPRResponseBytes))
	if err != nil {
		return PRResult{}, fmt.Errorf("read github PR response: %s", SanitizeToken(err.Error(), in.Token))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var ghErr struct {
			Message string `json:"message"`
			Errors  []struct {
				Message string `json:"message"`
			} `json:"errors"`
		}
		detail := strings.TrimSpace(string(respBody))
		if json.Unmarshal(respBody, &ghErr) == nil && ghErr.Message != "" {
			detail = ghErr.Message
			if len(ghErr.Errors) > 0 && ghErr.Errors[0].Message != "" {
				detail += ": " + ghErr.Errors[0].Message
			}
		}
		return PRResult{}, fmt.Errorf("github API returned %d: %s", resp.StatusCode, SanitizeToken(detail, in.Token))
	}

	var created struct {
		HTMLURL string `json:"html_url"`
		Number  int32  `json:"number"`
	}
	if err := json.Unmarshal(respBody, &created); err != nil {
		return PRResult{}, fmt.Errorf("decode github PR response: %w", err)
	}
	if created.HTMLURL == "" || created.Number == 0 {
		return PRResult{}, fmt.Errorf("github PR response missing html_url or number")
	}

	return PRResult{
		URL:    created.HTMLURL,
		Number: created.Number,
	}, nil
}

func packageDisplayName(packageKey string) string {
	if _, name, ok := strings.Cut(packageKey, ":"); ok && strings.TrimSpace(name) != "" {
		return strings.TrimSpace(name)
	}
	return strings.TrimSpace(packageKey)
}

func BuildPRTitle(job *remediation.ClaimedJob) string {
	if job.ScopeType == sqlc.RemediationScopeTypeProject {
		return fmt.Sprintf("fix(deps): remediate %d vulnerabilities in %s", len(job.FindingIDs), job.ProjectName)
	}
	pkg := packageDisplayName(job.PackageKey)
	if len(job.FindingIDs) > 1 {
		return fmt.Sprintf("fix(deps): remediate %d vulnerabilities in %s", len(job.FindingIDs), pkg)
	}
	return fmt.Sprintf("fix(deps): remediate vulnerability in %s", pkg)
}

// PRBodyInput is what the worker knows after committing: the agent's report (nil when it did not
// write a valid one), per-file line counts, the Trivy note, and the raw agent output as a fallback.
type PRBodyInput struct {
	Report      *AgentReport
	Files       []FileStat
	TrivyNote   string
	AgentOutput string
}

const (
	maxPRCellRunes   = 300
	maxPRTextRunes   = 4000
	maxPRBodyRunes   = 60000
	maxAgentOutRunes = 6000
)

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

// cell makes free text safe inside a Markdown table cell.
func cell(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	s = strings.ReplaceAll(s, "|", `\|`)
	if s == "" {
		return "—"
	}
	return truncateRunes(s, maxPRCellRunes)
}

var severityLabels = map[sqlc.Severity]string{
	sqlc.SeverityCritical: "Critical",
	sqlc.SeverityHigh:     "High",
	sqlc.SeverityMedium:   "Medium",
	sqlc.SeverityLow:      "Low",
}

func packageStatusLabel(p *ReportPackage) string {
	if p == nil {
		return "—"
	}
	label := "—"
	switch p.Status {
	case "fixed":
		label = "✅ Fixed"
	case "not_fixed":
		label = "⚠️ Not fixed"
	case "not_applicable":
		label = "➖ Not applicable"
	}
	if strings.TrimSpace(p.Note) != "" && p.Status != "fixed" {
		label += " · " + cell(p.Note)
	}
	return label
}

func checkResultLabel(result string) string {
	switch result {
	case "passed":
		return "✅ Passed"
	case "failed":
		return "❌ Failed"
	case "skipped":
		return "⏭️ Skipped"
	default:
		return "❔ " + cell(result)
	}
}

func BuildPRBody(job *remediation.ClaimedJob, in PRBodyInput) string {
	report := in.Report
	var lines []string
	section := func(title string, body ...string) {
		lines = append(lines, "", "## "+title, "")
		lines = append(lines, body...)
	}

	if report != nil && strings.TrimSpace(report.Summary) != "" {
		section("Summary", truncateRunes(strings.TrimSpace(report.Summary), maxPRTextRunes))
	} else {
		section("Summary", "The coding agent did not write a structured report. Its output is under **Agent output** below.")
	}

	packages := map[string]*ReportPackage{}
	if report != nil {
		for i := range report.Packages {
			packages[strings.ToLower(strings.TrimSpace(report.Packages[i].Name))] = &report.Packages[i]
		}
	}
	if len(job.Findings) > 0 {
		rows := []string{"| Advisory | Severity | Package | Before → After | Status |", "| --- | --- | --- | --- | --- |"}
		for _, f := range job.Findings {
			advisory := cell(f.AdvisoryID)
			if f.SourceURL != nil && strings.HasPrefix(*f.SourceURL, "https://") {
				advisory = fmt.Sprintf("[%s](%s)", advisory, *f.SourceURL)
			}
			severity := severityLabels[f.Severity]
			if severity == "" {
				severity = "Unknown"
			}
			if f.InKEV {
				severity += " · KEV"
			}
			pkg := packages[strings.ToLower(f.PackageName)]
			after := "—"
			if pkg != nil && strings.TrimSpace(pkg.To) != "" {
				after = "`" + cell(pkg.To) + "`"
			}
			rows = append(rows, fmt.Sprintf("| %s | %s | `%s` | `%s` → %s | %s |",
				advisory, severity, cell(f.PackageName), cell(f.Version), after, packageStatusLabel(pkg)))
		}
		section("Vulnerabilities", rows...)
	}

	if report != nil && strings.TrimSpace(report.Approach) != "" {
		section("Walkthrough", truncateRunes(strings.TrimSpace(report.Approach), maxPRTextRunes))
	}

	fileNotes := map[string]string{}
	if report != nil {
		for _, f := range report.Files {
			fileNotes[strings.TrimSpace(f.Path)] = f.Summary
		}
	}
	if len(in.Files) > 0 {
		rows := []string{"| File | +/− | Summary |", "| --- | --- | --- |"}
		for _, f := range in.Files {
			counts := fmt.Sprintf("+%d −%d", f.Added, f.Deleted)
			if f.Binary {
				counts = "binary"
			}
			rows = append(rows, fmt.Sprintf("| `%s` | %s | %s |", cell(f.Path), counts, cell(fileNotes[f.Path])))
		}
		section("Changes", rows...)
	}

	var checks []string
	if note := strings.TrimSpace(in.TrivyNote); note != "" {
		checks = append(checks, fmt.Sprintf("| Trivy lockfile scan | ✅ %s |", cell(strings.TrimPrefix(note, "Trivy lockfile scan: "))))
	}
	if report != nil {
		for _, c := range report.Checks {
			result := checkResultLabel(c.Result)
			if strings.TrimSpace(c.Details) != "" {
				result += " · " + cell(c.Details)
			}
			checks = append(checks, fmt.Sprintf("| `%s` | %s |", cell(c.Command), result))
		}
	}
	if len(checks) > 0 {
		section("Verification", append([]string{"| Check | Result |", "| --- | --- |"}, checks...)...)
	}

	if report != nil && len(report.FollowUps) > 0 {
		var items []string
		for _, fu := range report.FollowUps {
			if strings.TrimSpace(fu) != "" {
				items = append(items, "- "+truncateRunes(strings.Join(strings.Fields(fu), " "), maxPRCellRunes))
			}
		}
		if len(items) > 0 {
			section("Follow-ups", items...)
		}
	}

	if report == nil && strings.TrimSpace(in.AgentOutput) != "" {
		lines = append(lines, "",
			"<details>",
			"<summary>Agent output</summary>",
			"",
			"~~~~text",
			truncateRunes(strings.TrimSpace(in.AgentOutput), maxAgentOutRunes),
			"~~~~",
			"",
			"</details>",
		)
	}

	agent := fmt.Sprintf("%s · `%s`", cell(job.Agent.Name), cell(job.Agent.Binary))
	if job.Agent.Model != nil && strings.TrimSpace(*job.Agent.Model) != "" {
		agent += fmt.Sprintf(" · `%s`", cell(*job.Agent.Model))
	}
	lines = append(lines, "",
		"<details>",
		"<summary>Run details</summary>",
		"",
		"| Field | Value |",
		"| --- | --- |",
		fmt.Sprintf("| **Project** | %s |", cell(job.ProjectName)),
		fmt.Sprintf("| **Scope** | %s (%d finding(s)) |", job.ScopeType, len(job.FindingIDs)),
		fmt.Sprintf("| **Agent** | %s |", agent),
		fmt.Sprintf("| **Branch** | `%s` → `%s` |", job.BranchName, job.BaseBranch),
		fmt.Sprintf("| **Run ID** | `%s` |", job.RunID),
		"",
		"</details>",
		"",
		"---",
		"_Opened by **Warden**. Review the diff and CI checks before merging. Warden marks the findings as resolved on the next SBOM ingest after merge._",
	)

	return truncateRunes(strings.TrimSpace(strings.Join(lines, "\n")), maxPRBodyRunes)
}
