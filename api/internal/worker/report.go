package worker

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"warden/api/internal/remediation"
)

const maxReportBytes = 256 * 1024

// AgentReport is the structured result the coding agent writes to remediation.ReportFileName.
type AgentReport struct {
	Summary   string          `json:"summary"`
	Approach  string          `json:"approach"`
	Packages  []ReportPackage `json:"packages"`
	Files     []ReportFile    `json:"files"`
	Checks    []ReportCheck   `json:"checks"`
	FollowUps []string        `json:"followUps"`
}

type ReportPackage struct {
	Name   string `json:"name"`
	From   string `json:"from"`
	To     string `json:"to"`
	Status string `json:"status"`
	Note   string `json:"note"`
}

type ReportFile struct {
	Path    string `json:"path"`
	Summary string `json:"summary"`
}

type ReportCheck struct {
	Command string `json:"command"`
	Result  string `json:"result"`
	Details string `json:"details"`
}

// ReadAgentReport reads and always deletes the report file so it is never committed.
// It returns (nil, nil) when the agent did not write one.
func ReadAgentReport(worktreeDir string) (*AgentReport, error) {
	path := filepath.Join(worktreeDir, remediation.ReportFileName)
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, maxReportBytes+1))
	f.Close()
	if rmErr := os.Remove(path); rmErr != nil {
		return nil, fmt.Errorf("remove agent report: %w", rmErr)
	}
	if readErr != nil {
		return nil, readErr
	}
	if len(raw) > maxReportBytes {
		return nil, fmt.Errorf("agent report exceeds %d bytes", maxReportBytes)
	}

	var report AgentReport
	if err := json.Unmarshal(raw, &report); err != nil {
		return nil, fmt.Errorf("parse agent report: %w", err)
	}
	for i := range report.Packages {
		report.Packages[i].Status = strings.ToLower(strings.TrimSpace(report.Packages[i].Status))
	}
	for i := range report.Checks {
		report.Checks[i].Result = strings.ToLower(strings.TrimSpace(report.Checks[i].Result))
	}
	return &report, nil
}

// justifiesNoChanges reports whether the agent explained an empty diff: it listed the task's
// packages and claimed no fix. Without that, an empty diff means the agent did not do the work.
func (r *AgentReport) justifiesNoChanges() bool {
	if r == nil || len(r.Packages) == 0 {
		return false
	}
	for _, p := range r.Packages {
		if p.Status == "fixed" {
			return false
		}
	}
	return true
}

// noChangesSummary is the run summary for a run that ended without changes, keeping each
// package's justification since there is no pull request to carry the report.
func (r *AgentReport) noChangesSummary() string {
	var b strings.Builder
	b.WriteString(strings.TrimSpace(r.Summary))
	if b.Len() == 0 {
		b.WriteString("The agent made no changes.")
	}
	for _, p := range r.Packages {
		fmt.Fprintf(&b, "\n- %s %s (%s)", p.Name, p.From, p.Status)
		if note := strings.TrimSpace(p.Note); note != "" {
			b.WriteString(": " + note)
		}
	}
	return b.String()
}

// sanitized returns a copy with the GitHub token redacted from every free-text field.
func (r *AgentReport) sanitized(token string) *AgentReport {
	if r == nil {
		return nil
	}
	clean := func(s string) string { return SanitizeToken(s, token) }
	out := &AgentReport{Summary: clean(r.Summary), Approach: clean(r.Approach)}
	for _, p := range r.Packages {
		out.Packages = append(out.Packages, ReportPackage{
			Name: clean(p.Name), From: clean(p.From), To: clean(p.To), Status: p.Status, Note: clean(p.Note),
		})
	}
	for _, f := range r.Files {
		out.Files = append(out.Files, ReportFile{Path: clean(f.Path), Summary: clean(f.Summary)})
	}
	for _, c := range r.Checks {
		out.Checks = append(out.Checks, ReportCheck{Command: clean(c.Command), Result: c.Result, Details: clean(c.Details)})
	}
	for _, fu := range r.FollowUps {
		out.FollowUps = append(out.FollowUps, clean(fu))
	}
	return out
}

// buildRunReport merges the coding agent's structured report, git diff numstat, and Trivy
// verification note into the payload persisted on remediation_run.report_json.
func buildRunReport(report *AgentReport, files []FileStat, trivyNote string) *remediation.RunReport {
	trivy := strings.TrimSpace(trivyNote)
	if report == nil && len(files) == 0 && trivy == "" {
		return nil
	}

	out := &remediation.RunReport{
		TrivyNote: trivy,
	}

	fileNotes := map[string]string{}
	if report != nil {
		out.Summary = strings.TrimSpace(report.Summary)
		out.Approach = strings.TrimSpace(report.Approach)
		for _, p := range report.Packages {
			out.Packages = append(out.Packages, remediation.RunReportPackage{
				Name:   strings.TrimSpace(p.Name),
				From:   strings.TrimSpace(p.From),
				To:     strings.TrimSpace(p.To),
				Status: p.Status,
				Note:   strings.TrimSpace(p.Note),
			})
		}
		for _, f := range report.Files {
			path := strings.TrimSpace(f.Path)
			if path != "" {
				fileNotes[path] = strings.TrimSpace(f.Summary)
			}
		}
		for _, c := range report.Checks {
			out.Checks = append(out.Checks, remediation.RunReportCheck{
				Command: strings.TrimSpace(c.Command),
				Result:  c.Result,
				Details: strings.TrimSpace(c.Details),
			})
		}
		for _, fu := range report.FollowUps {
			if trimmed := strings.TrimSpace(fu); trimmed != "" {
				out.FollowUps = append(out.FollowUps, trimmed)
			}
		}
	}

	if len(files) > 0 {
		for _, f := range files {
			out.Files = append(out.Files, remediation.RunReportFile{
				Path:    f.Path,
				Added:   f.Added,
				Deleted: f.Deleted,
				Binary:  f.Binary,
				Summary: fileNotes[f.Path],
			})
		}
	} else if report != nil {
		for _, f := range report.Files {
			if path := strings.TrimSpace(f.Path); path != "" {
				out.Files = append(out.Files, remediation.RunReportFile{
					Path:    path,
					Summary: strings.TrimSpace(f.Summary),
				})
			}
		}
	}

	return out
}
