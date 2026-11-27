package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"warden/api/internal/secretscan"
)

type gitCLI struct {
	dir string
}

func (g gitCLI) commitExists(rev string) bool {
	return exec.Command("git", "-C", g.dir, "cat-file", "-e", rev+"^{commit}").Run() == nil
}

func (g gitCLI) mergeBase(a, b string) (string, bool) {
	out, err := exec.Command("git", "-C", g.dir, "merge-base", a, b).Output()
	if err != nil {
		return "", false
	}
	sha := strings.TrimSpace(string(out))
	return sha, sha != ""
}

// runScanner executes the scanner and returns its raw results. The raw output
// holds secret values, so it only lives in memory or in a private temp dir
// removed before returning.
func runScanner(ctx context.Context, scanner, repo string, r scanRange, extraArgs []string) ([]secretscan.Leak, error) {
	switch scanner {
	case secretscan.ScannerGitleaks:
		return runGitleaks(ctx, repo, r, extraArgs)
	case secretscan.ScannerTrufflehog:
		return runTrufflehog(ctx, repo, r, extraArgs)
	default:
		return nil, fmt.Errorf("scanner inválido %q: use gitleaks ou trufflehog", scanner)
	}
}

func runGitleaks(ctx context.Context, repo string, r scanRange, extraArgs []string) ([]secretscan.Leak, error) {
	dir, err := os.MkdirTemp("", "warden-scan-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	reportPath := filepath.Join(dir, "gitleaks.json")

	args := []string{
		"git", repo,
		"--report-format", "json",
		"--report-path", reportPath,
		"--exit-code", "0",
		"--no-banner",
		"--log-level", "warn",
	}
	if r.base != "" {
		args = append(args, "--log-opts", r.base+".."+r.head)
	}
	args = append(args, extraArgs...)

	cmd := exec.CommandContext(ctx, "gitleaks", args...)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("gitleaks falhou: %w", err)
	}

	f, err := os.Open(reportPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return secretscan.ParseGitleaks(f)
}

func runTrufflehog(ctx context.Context, repo string, r scanRange, extraArgs []string) ([]secretscan.Leak, error) {
	abs, err := filepath.Abs(repo)
	if err != nil {
		return nil, err
	}
	args := []string{"git", "file://" + filepath.ToSlash(abs), "--json", "--no-update"}
	if r.base != "" {
		args = append(args, "--since-commit", r.base, "--branch", r.head)
	}
	args = append(args, extraArgs...)

	var stdout bytes.Buffer
	cmd := exec.CommandContext(ctx, "trufflehog", args...)
	cmd.Stdout = &stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("trufflehog falhou: %w", err)
	}
	return secretscan.ParseTrufflehog(&stdout)
}
