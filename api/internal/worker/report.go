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
