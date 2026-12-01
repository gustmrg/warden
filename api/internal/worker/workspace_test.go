package worker

import (
	"context"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestWorkspacePathsLayout(t *testing.T) {
	runID := uuid.MustParse("12345678-aaaa-bbbb-cccc-111122223333")
	root := filepath.Join(t.TempDir(), ".warden")
	bare, wt, logFile := WorkspacePaths(root, "Acme Corp", "Payments Team", "billing-api", runID)

	wantBare := filepath.Join(root, "repos", "acme-corp", "payments-team", "billing-api.git")
	wantWT := filepath.Join(root, "workspaces", "acme-corp", "payments-team", "billing-api", "12345678")
	wantLog := filepath.Join(root, "logs", runID.String()+".log")

	if bare != wantBare {
		t.Fatalf("bare path = %q, want %q", bare, wantBare)
	}
	if wt != wantWT {
		t.Fatalf("worktree path = %q, want %q", wt, wantWT)
	}
	if logFile != wantLog {
		t.Fatalf("log path = %q, want %q", logFile, wantLog)
	}
}

func TestSanitizeTokenRedactsRawAndBase64(t *testing.T) {
	tok := "github_pat_1234567890secret"
	b64 := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + tok))
	msg := "fatal: auth failed for " + tok + " header=" + b64
	got := SanitizeToken(msg, tok)
	if strings.Contains(got, tok) || strings.Contains(got, b64) {
		t.Fatalf("token leaked in sanitized output: %q", got)
	}
}

func TestExecGitOpsBareWorktreeCommitAndPushLocal(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not available")
	}

	ctx := context.Background()
	tmp := t.TempDir()

	// Create a local "remote" bare repo + seed an initial commit on main.
	remoteDir := filepath.Join(tmp, "remote.git")
	seedDir := filepath.Join(tmp, "seed")
	runCmd := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	runCmd(tmp, "init", "--bare", remoteDir)
	runCmd(tmp, "init", "-b", "main", seedDir)
	if err := os.WriteFile(filepath.Join(seedDir, "package.json"), []byte(`{"name":"demo","dependencies":{"lodash":"4.17.19"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	runCmd(seedDir, "add", ".")
	runCmd(seedDir, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "init")
	runCmd(seedDir, "remote", "add", "origin", remoteDir)
	runCmd(seedDir, "push", "-u", "origin", "main")
	runCmd(remoteDir, "symbolic-ref", "HEAD", "refs/heads/main")

	gitOps := &ExecGitOps{}
	defaultBranch, err := gitOps.ResolveDefaultBranch(ctx, remoteDir, "")
	if err != nil || defaultBranch != "main" {
		t.Fatalf("ResolveDefaultBranch = (%q, %v), want (main, nil)", defaultBranch, err)
	}

	wardenRoot := filepath.Join(tmp, ".warden")
	runID := uuid.New()
	bareDir, wtDir, _ := WorkspacePaths(wardenRoot, "acme", "core", "demo", runID)

	if err := gitOps.EnsureBareRepo(ctx, bareDir, remoteDir, ""); err != nil {
		t.Fatalf("EnsureBareRepo failed: %v", err)
	}
	if err := gitOps.CreateWorktree(ctx, bareDir, wtDir, "main", "warden/fix-lodash-test"); err != nil {
		t.Fatalf("CreateWorktree failed: %v", err)
	}

	// No changes yet -> ErrNoChanges
	author := CommitIdentity{Name: "Octo Cat", Email: "583231+octocat@users.noreply.github.com"}
	if _, err := gitOps.CommitChanges(ctx, wtDir, "main", "empty", author); err != ErrNoChanges {
		t.Fatalf("expected ErrNoChanges, got %v", err)
	}

	// Simulate coding agent editing package.json in the worktree
	if err := os.WriteFile(filepath.Join(wtDir, "package.json"), []byte(`{"name":"demo","dependencies":{"lodash":"4.17.21"}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	sha, err := gitOps.CommitChanges(ctx, wtDir, "main", "fix(deps): bump lodash", author)
	if err != nil || len(sha) < 7 {
		t.Fatalf("CommitChanges = (%q, %v)", sha, err)
	}
	logCmd := exec.Command("git", "log", "-1", "--format=%an <%ae>|%cn <%ce>")
	logCmd.Dir = wtDir
	identity, err := logCmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	wantIdentity := "Octo Cat <583231+octocat@users.noreply.github.com>"
	if got := strings.TrimSpace(string(identity)); got != wantIdentity+"|"+wantIdentity {
		t.Fatalf("commit author|committer = %q, want token owner %q", got, wantIdentity)
	}

	stats, err := gitOps.DiffNumstat(ctx, wtDir, "main")
	if err != nil || len(stats) != 1 || stats[0] != (FileStat{Path: "package.json", Added: 1, Deleted: 1}) {
		t.Fatalf("DiffNumstat = (%+v, %v)", stats, err)
	}

	if err := gitOps.PushBranch(ctx, wtDir, remoteDir, "warden/fix-lodash-test", ""); err != nil {
		t.Fatalf("PushBranch failed: %v", err)
	}

	if err := gitOps.RemoveWorktree(ctx, bareDir, wtDir); err != nil {
		t.Fatalf("RemoveWorktree failed: %v", err)
	}
	if _, err := os.Stat(wtDir); !os.IsNotExist(err) {
		t.Fatalf("expected worktree dir %q to be removed", wtDir)
	}
	if _, err := os.Stat(filepath.Join(bareDir, "HEAD")); err != nil {
		t.Fatalf("expected bare cache %q to remain intact: %v", bareDir, err)
	}
}
