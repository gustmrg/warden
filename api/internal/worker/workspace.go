package worker

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"warden/api/internal/remediation"
)

var ErrNoChanges = errors.New("agent completed without modifying any repository files")

// DefaultWorkspaceDir returns ~/.warden when a home directory is available.
func DefaultWorkspaceDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", fmt.Errorf("resolve user home directory: %w", err)
	}
	return filepath.Join(home, ".warden"), nil
}

// WorkspacePaths computes the organized bare repo cache, isolated worktree dir, and log file path
// under the configured root (default ~/.warden).
func WorkspacePaths(root, orgSlug, groupSlug, projectSlug string, runID uuid.UUID) (bareRepoDir, worktreeDir, logFile string) {
	org := remediation.SlugifySegment(orgSlug)
	group := remediation.SlugifySegment(groupSlug)
	proj := remediation.SlugifySegment(projectSlug)
	shortID := strings.ReplaceAll(runID.String(), "-", "")
	if len(shortID) > 8 {
		shortID = shortID[:8]
	}

	bareRepoDir = filepath.Join(root, "repos", org, group, proj+".git")
	worktreeDir = filepath.Join(root, "workspaces", org, group, proj, shortID)
	logFile = filepath.Join(root, "logs", runID.String()+".log")
	return bareRepoDir, worktreeDir, logFile
}

// SanitizeToken strips raw tokens and their Basic Auth base64 forms from error/log messages.
func SanitizeToken(msg, token string) string {
	if token == "" || msg == "" {
		return msg
	}
	out := strings.ReplaceAll(msg, token, "[REDACTED]")
	basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
	return strings.ReplaceAll(out, basic, "[REDACTED]")
}

func githubTokenForURL(rawURL, token string) string {
	if token == "" {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	if strings.EqualFold(u.Hostname(), "github.com") {
		return token
	}
	return ""
}

type GitOps interface {
	ResolveDefaultBranch(ctx context.Context, repoURL, token string) (string, error)
	EnsureBareRepo(ctx context.Context, bareRepoDir, repoURL, token string) error
	CreateWorktree(ctx context.Context, bareRepoDir, worktreeDir, baseBranch, newBranch string) error
	RemoveWorktree(ctx context.Context, bareRepoDir, worktreeDir string) error
	CommitChanges(ctx context.Context, worktreeDir, baseBranch, message string, author CommitIdentity) (commitSHA string, err error)
	DiffNumstat(ctx context.Context, worktreeDir, baseBranch string) ([]FileStat, error)
	PushBranch(ctx context.Context, worktreeDir, repoURL, branchName, token string) error
}

type ExecGitOps struct {
	GitBinary string
}

func (g *ExecGitOps) gitBin() string {
	if g != nil && strings.TrimSpace(g.GitBinary) != "" {
		return g.GitBinary
	}
	return "git"
}

func gitEnvWithToken(repoURL, token string) []string {
	env := append(filteredEnvWithout("GITHUB_TOKEN"), "GIT_TERMINAL_PROMPT=0")
	tok := githubTokenForURL(repoURL, token)
	if tok != "" {
		basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + tok))
		env = append(env,
			"GIT_CONFIG_COUNT=1",
			"GIT_CONFIG_KEY_0=http.extraHeader",
			"GIT_CONFIG_VALUE_0=Authorization: Basic "+basic,
		)
	}
	return env
}

func (g *ExecGitOps) runGit(ctx context.Context, dir, repoURL, token string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, g.gitBin(), args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = gitEnvWithToken(repoURL, token)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("git %s: %s", args[0], SanitizeToken(msg, token))
	}
	return stdout.String(), nil
}

func (g *ExecGitOps) ResolveDefaultBranch(ctx context.Context, repoURL, token string) (string, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	out, err := g.runGit(cmdCtx, "", repoURL, token, "ls-remote", "--symref", repoURL, "HEAD")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ref: refs/heads/") {
			rest := strings.TrimPrefix(line, "ref: refs/heads/")
			if branch, _, ok := strings.Cut(rest, "\t"); ok && strings.TrimSpace(branch) != "" {
				return strings.TrimSpace(branch), nil
			}
			fields := strings.Fields(rest)
			if len(fields) > 0 && fields[0] != "" {
				return fields[0], nil
			}
		}
	}
	return "main", nil
}

func (g *ExecGitOps) EnsureBareRepo(ctx context.Context, bareRepoDir, repoURL, token string) error {
	cmdCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	if _, err := os.Stat(filepath.Join(bareRepoDir, "HEAD")); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(bareRepoDir), 0o755); err != nil {
			return fmt.Errorf("create bare repo parent dir: %w", err)
		}
		if _, err := g.runGit(cmdCtx, "", repoURL, token, "clone", "--bare", repoURL, bareRepoDir); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}

	// Ensure remote URL is up to date and fetch all remote heads into refs/remotes/origin/*.
	if _, err := g.runGit(cmdCtx, "", "", "", "--git-dir", bareRepoDir, "remote", "set-url", "origin", repoURL); err != nil {
		return err
	}
	if _, err := g.runGit(cmdCtx, "", repoURL, token, "--git-dir", bareRepoDir, "fetch", "--prune", "origin", "+refs/heads/*:refs/remotes/origin/*"); err != nil {
		return err
	}
	return nil
}

func (g *ExecGitOps) CreateWorktree(ctx context.Context, bareRepoDir, worktreeDir, baseBranch, newBranch string) error {
	cmdCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	if err := os.MkdirAll(filepath.Dir(worktreeDir), 0o755); err != nil {
		return fmt.Errorf("create worktree parent dir: %w", err)
	}
	// Clean up stale worktree dir if it exists from an interrupted run.
	_ = g.RemoveWorktree(cmdCtx, bareRepoDir, worktreeDir)

	startPoint := "refs/remotes/origin/" + strings.TrimSpace(baseBranch)
	_, err := g.runGit(cmdCtx, "", "", "", "--git-dir", bareRepoDir, "worktree", "add", "-B", newBranch, worktreeDir, startPoint)
	return err
}

func (g *ExecGitOps) RemoveWorktree(ctx context.Context, bareRepoDir, worktreeDir string) error {
	cmdCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	if _, err := os.Stat(bareRepoDir); err == nil {
		_, _ = g.runGit(cmdCtx, "", "", "", "--git-dir", bareRepoDir, "worktree", "remove", "--force", worktreeDir)
		_, _ = g.runGit(cmdCtx, "", "", "", "--git-dir", bareRepoDir, "worktree", "prune")
	}
	if err := os.RemoveAll(worktreeDir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (g *ExecGitOps) CommitChanges(ctx context.Context, worktreeDir, baseBranch, message string, author CommitIdentity) (string, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	statusOut, err := g.runGit(cmdCtx, worktreeDir, "", "", "status", "--porcelain")
	if err != nil {
		return "", err
	}

	if strings.TrimSpace(statusOut) != "" {
		if _, err := g.runGit(cmdCtx, worktreeDir, "", "", "add", "-A"); err != nil {
			return "", err
		}
		if _, err := g.runGit(
			cmdCtx, worktreeDir, "", "",
			"-c", "user.name="+author.Name,
			"-c", "user.email="+author.Email,
			"commit", "-m", message,
		); err != nil {
			return "", err
		}
	}

	// Verify there is at least one commit ahead of the base branch.
	baseRef := "refs/remotes/origin/" + strings.TrimSpace(baseBranch)
	aheadOut, err := g.runGit(cmdCtx, worktreeDir, "", "", "rev-list", "--count", baseRef+"..HEAD")
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(aheadOut) == "0" {
		return "", ErrNoChanges
	}

	shaOut, err := g.runGit(cmdCtx, worktreeDir, "", "", "rev-parse", "HEAD")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(shaOut), nil
}

// FileStat is one file's line counts from `git diff --numstat`. Binary files have no counts.
type FileStat struct {
	Path    string
	Added   int
	Deleted int
	Binary  bool
}

func (g *ExecGitOps) DiffNumstat(ctx context.Context, worktreeDir, baseBranch string) ([]FileStat, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	baseRef := "refs/remotes/origin/" + strings.TrimSpace(baseBranch)
	out, err := g.runGit(cmdCtx, worktreeDir, "", "", "diff", "--numstat", baseRef+"..HEAD")
	if err != nil {
		return nil, err
	}
	var stats []FileStat
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		parts := strings.SplitN(line, "\t", 3)
		if len(parts) != 3 {
			continue
		}
		st := FileStat{Path: parts[2]}
		if parts[0] == "-" {
			st.Binary = true
		} else {
			st.Added, _ = strconv.Atoi(parts[0])
			st.Deleted, _ = strconv.Atoi(parts[1])
		}
		stats = append(stats, st)
	}
	return stats, nil
}

func (g *ExecGitOps) PushBranch(ctx context.Context, worktreeDir, repoURL, branchName, token string) error {
	cmdCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	_, err := g.runGit(cmdCtx, worktreeDir, repoURL, token, "push", "-u", "origin", branchName)
	return err
}

func filteredEnvWithout(keys ...string) []string {
	blocked := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		blocked[strings.ToUpper(k)] = struct{}{}
	}
	env := os.Environ()
	out := make([]string, 0, len(env))
	for _, entry := range env {
		name, _, ok := strings.Cut(entry, "=")
		if ok {
			if _, skip := blocked[strings.ToUpper(name)]; skip {
				continue
			}
		}
		out = append(out, entry)
	}
	return out
}
