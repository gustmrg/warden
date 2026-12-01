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

const defaultGitHubAPIBaseURL = "https://api.github.com"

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

type PRCreator interface {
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

func (c *GitHubPRCreator) CreatePR(ctx context.Context, in CreatePRInput) (PRResult, error) {
	baseURL := strings.TrimRight(c.BaseURL, "/")
	if baseURL == "" {
		baseURL = defaultGitHubAPIBaseURL
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/pulls", baseURL, in.Owner, in.Repo)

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
	req.Header.Set("Authorization", "Bearer "+in.Token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "warden-worker")

	httpClient := c.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return PRResult{}, fmt.Errorf("github create PR request: %s", SanitizeToken(err.Error(), in.Token))
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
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

func BuildPRBody(job *remediation.ClaimedJob, summary, trivyNote string) string {
	pkg := "`" + packageDisplayName(job.PackageKey) + "`"
	if job.ScopeType == sqlc.RemediationScopeTypeProject {
		pkg = "All packages with open findings"
	}
	lines := []string{
		"## Automated vulnerability remediation",
		"",
		fmt.Sprintf("Opened automatically by **Warden** using **%s** (`%s`).", job.Agent.Name, job.Agent.Binary),
		"",
		"| Field | Value |",
		"| --- | --- |",
		fmt.Sprintf("| **Project** | %s |", job.ProjectName),
		fmt.Sprintf("| **Package** | %s |", pkg),
		fmt.Sprintf("| **Scope** | %s (%d finding(s)) |", job.ScopeType, len(job.FindingIDs)),
		fmt.Sprintf("| **Branch** | `%s` → `%s` |", job.BranchName, job.BaseBranch),
		fmt.Sprintf("| **Run ID** | `%s` |", job.RunID),
	}

	if strings.TrimSpace(trivyNote) != "" {
		lines = append(lines, "", "## Lockfile verification", "", trivyNote)
	}

	if strings.TrimSpace(summary) != "" {
		lines = append(lines, "", "## Agent summary", "", strings.TrimSpace(summary))
	}

	lines = append(lines,
		"",
		"---",
		"_Review the diff and CI checks before merging. Warden will mark the finding as resolved automatically on the next SBOM ingest after merge._",
	)
	return strings.Join(lines, "\n")
}
