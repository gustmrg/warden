package worker

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"warden/api/internal/remediation"
	"warden/api/internal/store/sqlc"
)

type appendedLogChunk struct {
	seq     int32
	content string
}

type fakeAPIClient struct {
	mu            sync.Mutex
	updates       []ProgressPayload
	logChunks     []appendedLogChunk
	status        sqlc.RemediationStatus
	claimJob      *remediation.ClaimedJob
	freshToken    string
	refreshErr    error
	refreshCalled int
}

func (f *fakeAPIClient) RefreshGitHubToken(_ context.Context, _ uuid.UUID) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refreshCalled++
	return f.freshToken, f.refreshErr
}

func (f *fakeAPIClient) ClaimNext(_ context.Context) (*remediation.ClaimedJob, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	j := f.claimJob
	f.claimJob = nil
	return j, nil
}

func (f *fakeAPIClient) UpdateProgress(_ context.Context, _ uuid.UUID, payload ProgressPayload) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates = append(f.updates, payload)
	return nil
}

func (f *fakeAPIClient) AppendLog(_ context.Context, _ uuid.UUID, seq int32, content string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logChunks = append(f.logChunks, appendedLogChunk{seq: seq, content: content})
	return nil
}

func (f *fakeAPIClient) GetStatus(_ context.Context, _ uuid.UUID) (sqlc.RemediationStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.status == "" {
		return sqlc.RemediationStatusRunning, nil
	}
	return f.status, nil
}

type fakeGitOps struct {
	defaultBranch  string
	commitSHA      string
	commitAuthor   CommitIdentity
	commitErr      error
	pushedBranch   string
	pushedToken    string
	removedWT      bool
	ensuredRepo    bool
	diffStats      []FileStat
	reportAtCommit bool
}

func (g *fakeGitOps) ResolveDefaultBranch(_ context.Context, _, _ string) (string, error) {
	if g.defaultBranch == "" {
		return "main", nil
	}
	return g.defaultBranch, nil
}
func (g *fakeGitOps) EnsureBareRepo(_ context.Context, _, _, _ string) error {
	g.ensuredRepo = true
	return nil
}
func (g *fakeGitOps) CreateWorktree(_ context.Context, _, _, _, _ string) error { return nil }
func (g *fakeGitOps) RemoveWorktree(_ context.Context, _, _ string) error {
	g.removedWT = true
	return nil
}
func (g *fakeGitOps) CommitChanges(_ context.Context, worktreeDir, _, _ string, author CommitIdentity) (string, error) {
	g.commitAuthor = author
	_, statErr := os.Stat(filepath.Join(worktreeDir, remediation.ReportFileName))
	g.reportAtCommit = statErr == nil
	if g.commitErr != nil {
		return "", g.commitErr
	}
	return g.commitSHA, nil
}
func (g *fakeGitOps) DiffNumstat(_ context.Context, _, _ string) ([]FileStat, error) {
	return g.diffStats, nil
}
func (g *fakeGitOps) PushBranch(_ context.Context, _, _, branchName, token string) error {
	g.pushedBranch = branchName
	g.pushedToken = token
	return nil
}

type fakeCLIRunner struct {
	fn           func(ctx context.Context, req CLIRunRequest) (CLIRunResult, error)
	preflightErr error
}

func (c *fakeCLIRunner) Preflight(_ remediation.ClaimedAgentConfig) error {
	return c.preflightErr
}

func (c *fakeCLIRunner) Run(ctx context.Context, req CLIRunRequest) (CLIRunResult, error) {
	return c.fn(ctx, req)
}

type fakePRCreator struct {
	created       []CreatePRInput
	result        PRResult
	err           error
	identity      CommitIdentity
	identityErr   error
	identityCalls int
}

func (p *fakePRCreator) ResolveCommitIdentity(_ context.Context, _ string) (CommitIdentity, error) {
	p.identityCalls++
	if p.identityErr != nil {
		return CommitIdentity{}, p.identityErr
	}
	if p.identity == (CommitIdentity{}) {
		return CommitIdentity{Name: "Token Owner", Email: "1+owner@users.noreply.github.com"}, nil
	}
	return p.identity, nil
}

func (p *fakePRCreator) CreatePR(_ context.Context, in CreatePRInput) (PRResult, error) {
	p.created = append(p.created, in)
	return p.result, p.err
}

func sampleJob() *remediation.ClaimedJob {
	return &remediation.ClaimedJob{
		RunID:          uuid.New(),
		OrganizationID: uuid.New(),
		ProjectID:      uuid.New(),
		ProjectName:    "billing-api",
		OrgSlug:        "acme",
		GroupSlug:      "core",
		ProjectSlug:    "billing-api",
		RepoURL:        "https://github.com/acme/billing-api",
		RepoOwner:      "acme",
		RepoName:       "billing-api",
		GitHubToken:    "github_pat_secret_xyz9876",
		ScopeType:      sqlc.RemediationScopeTypeFinding,
		PackageKey:     "npm:lodash",
		BaseBranch:     "",
		BranchName:     "warden/fix-lodash-12345678",
		OpenAsDraft:    true,
		Prompt:         "Fix lodash",
		Agent: remediation.ClaimedAgentConfig{
			ID:             uuid.New(),
			Name:           "Claude Code",
			Preset:         sqlc.AgentPresetClaude,
			Binary:         "claude",
			TimeoutSeconds: 60,
		},
		FindingIDs: []uuid.UUID{uuid.New()},
	}
}

func TestRunnerProcessJobSuccess(t *testing.T) {
	api := &fakeAPIClient{}
	git := &fakeGitOps{defaultBranch: "main", commitSHA: "abcdef1234567890"}
	cli := &fakeCLIRunner{
		fn: func(_ context.Context, req CLIRunRequest) (CLIRunResult, error) {
			if !strings.Contains(req.WorktreeDir, "workspaces") {
				t.Fatalf("unexpected worktreeDir: %q", req.WorktreeDir)
			}
			if !strings.HasPrefix(req.Prompt, "Fix lodash\n") || !strings.Contains(req.Prompt, "You have 45 minutes in total") {
				t.Fatalf("expected stored prompt followed by the effective time budget, got %q", req.Prompt)
			}
			return CLIRunResult{
				OutputTail: "Upgraded lodash to 4.17.21\nAll tests passed.",
				Summary:    "Upgraded lodash to 4.17.21.",
			}, nil
		},
	}
	prs := &fakePRCreator{
		result:   PRResult{URL: "https://github.com/acme/billing-api/pull/99", Number: 99},
		identity: CommitIdentity{Name: "Octo Cat", Email: "583231+octocat@users.noreply.github.com"},
	}

	runner := &Runner{
		Client:       api,
		Git:          git,
		CLI:          cli,
		PRs:          prs,
		WorkspaceDir: t.TempDir(),
	}

	job := sampleJob()
	job.Agent.TimeoutSeconds = 2700
	runner.ProcessJob(context.Background(), job)

	if !git.removedWT {
		t.Fatal("expected worktree to be cleaned up after completion")
	}
	if git.commitAuthor != prs.identity {
		t.Fatalf("expected commit authored by token owner %+v, got %+v", prs.identity, git.commitAuthor)
	}
	if git.pushedBranch != job.BranchName {
		t.Fatalf("expected pushedBranch=%q, got %q", job.BranchName, git.pushedBranch)
	}
	if api.refreshCalled != 0 || git.pushedToken != job.GitHubToken {
		t.Fatalf("expected a personal access token to be used as-is, got refreshes=%d push=%q", api.refreshCalled, git.pushedToken)
	}
	if len(prs.created) != 1 || !prs.created[0].Draft || prs.created[0].Base != "main" {
		t.Fatalf("unexpected PR creation payload: %+v", prs.created)
	}

	last := api.updates[len(api.updates)-1]
	if last.Status != sqlc.RemediationStatusSucceeded || last.PRURL == nil || *last.PRURL != "https://github.com/acme/billing-api/pull/99" {
		t.Fatalf("unexpected final update: %+v", last)
	}
}

func TestRunnerProcessJobWithGitHubAppCommitsAsBotAndRefreshesToken(t *testing.T) {
	api := &fakeAPIClient{freshToken: "ghs_fresh_token_456"}
	git := &fakeGitOps{defaultBranch: "main", commitSHA: "abcdef1234567890"}
	cli := &fakeCLIRunner{
		fn: func(_ context.Context, _ CLIRunRequest) (CLIRunResult, error) {
			return CLIRunResult{Summary: "Upgraded lodash."}, nil
		},
	}
	prs := &fakePRCreator{result: PRResult{URL: "https://github.com/acme/billing-api/pull/7", Number: 7}}
	runner := &Runner{Client: api, Git: git, CLI: cli, PRs: prs, WorkspaceDir: t.TempDir()}

	job := sampleJob()
	expiresAt := time.Now().Add(time.Hour)
	job.GitHubToken = "ghs_claimed_token_123"
	job.GitHubTokenExpiresAt = &expiresAt
	job.CommitAuthor = &remediation.CommitAuthor{Name: "warden-autofix[bot]", Email: "4242+warden-autofix[bot]@users.noreply.github.com"}
	runner.ProcessJob(context.Background(), job)

	if prs.identityCalls != 0 {
		t.Fatal("expected no GET /user lookup when the job carries the App's commit author")
	}
	if want := CommitIdentity(*job.CommitAuthor); git.commitAuthor != want {
		t.Fatalf("expected commit authored by %+v, got %+v", want, git.commitAuthor)
	}
	if api.refreshCalled != 1 || git.pushedToken != "ghs_fresh_token_456" ||
		len(prs.created) != 1 || prs.created[0].Token != "ghs_fresh_token_456" {
		t.Fatalf("expected push and PR with the refreshed token, got refreshes=%d push=%q prs=%+v", api.refreshCalled, git.pushedToken, prs.created)
	}
	if last := api.updates[len(api.updates)-1]; last.Status != sqlc.RemediationStatusSucceeded {
		t.Fatalf("unexpected final update: %+v", last)
	}
}

func TestRunnerProcessJobFailsBeforePushWhenTokenRefreshFails(t *testing.T) {
	api := &fakeAPIClient{refreshErr: errors.New("warden API (502): GitHub App installation was removed")}
	git := &fakeGitOps{defaultBranch: "main", commitSHA: "abcdef1234567890"}
	cli := &fakeCLIRunner{
		fn: func(_ context.Context, _ CLIRunRequest) (CLIRunResult, error) {
			return CLIRunResult{Summary: "Upgraded lodash."}, nil
		},
	}
	prs := &fakePRCreator{}
	runner := &Runner{Client: api, Git: git, CLI: cli, PRs: prs, WorkspaceDir: t.TempDir()}

	job := sampleJob()
	expiresAt := time.Now().Add(time.Hour)
	job.GitHubTokenExpiresAt = &expiresAt
	job.CommitAuthor = &remediation.CommitAuthor{Name: "warden-autofix[bot]", Email: "4242+warden-autofix[bot]@users.noreply.github.com"}
	runner.ProcessJob(context.Background(), job)

	if git.pushedBranch != "" || len(prs.created) != 0 {
		t.Fatalf("expected no push or PR when the token refresh fails, got push=%q prs=%d", git.pushedBranch, len(prs.created))
	}
	last := api.updates[len(api.updates)-1]
	if last.Status != sqlc.RemediationStatusFailed || last.ErrorMessage == nil || !strings.Contains(*last.ErrorMessage, "installation was removed") {
		t.Fatalf("unexpected final update: %+v", last)
	}
}

func TestRunnerProcessJobBuildsPRBodyFromAgentReport(t *testing.T) {
	api := &fakeAPIClient{}
	git := &fakeGitOps{
		commitSHA: "abcdef1234567890",
		diffStats: []FileStat{{Path: "package.json", Added: 1}},
	}
	cli := &fakeCLIRunner{
		fn: func(_ context.Context, req CLIRunRequest) (CLIRunResult, error) {
			if err := os.MkdirAll(req.WorktreeDir, 0o755); err != nil {
				return CLIRunResult{}, err
			}
			report := `{"summary":"Pins lodash to 4.17.21.","files":[{"path":"package.json","summary":"Bumps lodash"}]}`
			if err := os.WriteFile(filepath.Join(req.WorktreeDir, remediation.ReportFileName), []byte(report), 0o644); err != nil {
				return CLIRunResult{}, err
			}
			return CLIRunResult{OutputTail: "build output noise", Summary: "build output noise"}, nil
		},
	}
	prs := &fakePRCreator{result: PRResult{URL: "https://github.com/acme/billing-api/pull/100", Number: 100}}

	runner := &Runner{Client: api, Git: git, CLI: cli, PRs: prs, WorkspaceDir: t.TempDir()}
	runner.ProcessJob(context.Background(), sampleJob())

	if git.reportAtCommit {
		t.Fatal("expected the agent report to be removed before committing")
	}
	if len(prs.created) != 1 {
		t.Fatalf("expected one PR, got %d", len(prs.created))
	}
	body := prs.created[0].Body
	if !strings.Contains(body, "Pins lodash to 4.17.21.") || !strings.Contains(body, "| `package.json` | +1 −0 | Bumps lodash |") ||
		strings.Contains(body, "build output noise") {
		t.Fatalf("unexpected PR body:\n%s", body)
	}
	last := api.updates[len(api.updates)-1]
	if last.Summary == nil || *last.Summary != "Pins lodash to 4.17.21." {
		t.Fatalf("expected run summary from the agent report, got %v", last.Summary)
	}
}

func TestRunnerProcessJobFailsBeforeCloneWhenTokenOwnerUnknown(t *testing.T) {
	job := sampleJob()
	api := &fakeAPIClient{}
	git := &fakeGitOps{}
	cli := &fakeCLIRunner{
		fn: func(_ context.Context, _ CLIRunRequest) (CLIRunResult, error) {
			t.Fatal("agent CLI must not run without a commit identity")
			return CLIRunResult{}, nil
		},
	}
	prs := &fakePRCreator{identityErr: errors.New("github API returned 401: Bad credentials")}

	runner := &Runner{Client: api, Git: git, CLI: cli, PRs: prs, WorkspaceDir: t.TempDir()}
	runner.ProcessJob(context.Background(), job)

	if git.ensuredRepo {
		t.Fatal("expected no clone when the token owner cannot be resolved")
	}
	last := api.updates[len(api.updates)-1]
	if last.Status != sqlc.RemediationStatusFailed || last.ErrorMessage == nil || !strings.Contains(*last.ErrorMessage, "401") {
		t.Fatalf("unexpected final update: %+v", last)
	}
}

func TestRunnerProcessJobNoChangesDoesNotPushOrOpenPR(t *testing.T) {
	api := &fakeAPIClient{}
	git := &fakeGitOps{commitErr: ErrNoChanges}
	cli := &fakeCLIRunner{
		fn: func(_ context.Context, _ CLIRunRequest) (CLIRunResult, error) {
			return CLIRunResult{OutputTail: "Vulnerability not reachable"}, nil
		},
	}
	prs := &fakePRCreator{}

	runner := &Runner{
		Client:       api,
		Git:          git,
		CLI:          cli,
		PRs:          prs,
		WorkspaceDir: t.TempDir(),
	}

	runner.ProcessJob(context.Background(), sampleJob())

	if git.pushedBranch != "" || len(prs.created) != 0 {
		t.Fatal("expected no push or PR when agent produced no changes")
	}
	last := api.updates[len(api.updates)-1]
	if last.Status != sqlc.RemediationStatusFailed || last.ErrorMessage == nil || !strings.Contains(*last.ErrorMessage, "without modifying") {
		t.Fatalf("unexpected final update: %+v", last)
	}
}

func writeReportAgent(report string) *fakeCLIRunner {
	return &fakeCLIRunner{
		fn: func(_ context.Context, req CLIRunRequest) (CLIRunResult, error) {
			if err := os.MkdirAll(req.WorktreeDir, 0o755); err != nil {
				return CLIRunResult{}, err
			}
			if err := os.WriteFile(filepath.Join(req.WorktreeDir, remediation.ReportFileName), []byte(report), 0o644); err != nil {
				return CLIRunResult{}, err
			}
			return CLIRunResult{OutputTail: "agent output"}, nil
		},
	}
}

func TestRunnerProcessJobReportedNoChangesFinishesWithoutPR(t *testing.T) {
	api := &fakeAPIClient{}
	git := &fakeGitOps{commitErr: ErrNoChanges}
	cli := writeReportAgent(`{"summary":"The vulnerable API is never called.","packages":[{"name":"ip","from":"2.0.1","to":"2.0.1","status":"not_fixed","note":"Only ip.toString() is used, in the tracker server."}]}`)
	prs := &fakePRCreator{}

	runner := &Runner{Client: api, Git: git, CLI: cli, PRs: prs, WorkspaceDir: t.TempDir()}
	runner.ProcessJob(context.Background(), sampleJob())

	if git.pushedBranch != "" || len(prs.created) != 0 {
		t.Fatal("expected no push or PR when the agent reported that no changes were needed")
	}
	last := api.updates[len(api.updates)-1]
	if last.Status != sqlc.RemediationStatusNoChanges || last.ErrorMessage != nil {
		t.Fatalf("unexpected final update: %+v", last)
	}
	if last.Summary == nil || !strings.Contains(*last.Summary, "The vulnerable API is never called.") ||
		!strings.Contains(*last.Summary, "Only ip.toString() is used") {
		t.Fatalf("expected the report justification in the run summary, got %v", last.Summary)
	}
	if last.LogTail == nil {
		t.Fatal("expected the agent log to be kept")
	}
}

func TestRunnerProcessJobNoChangesFailsWhenReportClaimsAFix(t *testing.T) {
	api := &fakeAPIClient{}
	git := &fakeGitOps{commitErr: ErrNoChanges}
	cli := writeReportAgent(`{"summary":"Bumped lodash.","packages":[{"name":"lodash","from":"4.17.20","to":"4.17.21","status":"fixed"}]}`)

	runner := &Runner{Client: api, Git: git, CLI: cli, PRs: &fakePRCreator{}, WorkspaceDir: t.TempDir()}
	runner.ProcessJob(context.Background(), sampleJob())

	last := api.updates[len(api.updates)-1]
	if last.Status != sqlc.RemediationStatusFailed || last.ErrorMessage == nil || !strings.Contains(*last.ErrorMessage, "without modifying") {
		t.Fatalf("unexpected final update: %+v", last)
	}
}

func TestRunnerProcessJobSanitizesTokenOnFailure(t *testing.T) {
	job := sampleJob()
	api := &fakeAPIClient{}
	git := &fakeGitOps{}
	cli := &fakeCLIRunner{
		fn: func(_ context.Context, _ CLIRunRequest) (CLIRunResult, error) {
			return CLIRunResult{OutputTail: "oops " + job.GitHubToken}, errors.New("boom " + job.GitHubToken)
		},
	}
	prs := &fakePRCreator{}

	runner := &Runner{
		Client:               api,
		Git:                  git,
		CLI:                  cli,
		PRs:                  prs,
		WorkspaceDir:         t.TempDir(),
		KeepFailedWorkspaces: true,
	}

	runner.ProcessJob(context.Background(), job)

	if git.removedWT {
		t.Fatal("expected failed worktree to be retained when KeepFailedWorkspaces=true")
	}
	last := api.updates[len(api.updates)-1]
	if last.Status != sqlc.RemediationStatusFailed {
		t.Fatalf("expected failed status, got %q", last.Status)
	}
	if last.ErrorMessage == nil || strings.Contains(*last.ErrorMessage, job.GitHubToken) {
		t.Fatalf("token leaked in ErrorMessage: %v", last.ErrorMessage)
	}
	if last.LogTail == nil || strings.Contains(*last.LogTail, job.GitHubToken) {
		t.Fatalf("token leaked in LogTail: %v", last.LogTail)
	}
}

func TestRunnerProcessJobRespectsUserCancellation(t *testing.T) {
	api := &fakeAPIClient{status: sqlc.RemediationStatusCancelled}
	git := &fakeGitOps{commitSHA: "abc1234"}
	cli := &fakeCLIRunner{
		fn: func(ctx context.Context, _ CLIRunRequest) (CLIRunResult, error) {
			<-ctx.Done()
			return CLIRunResult{}, ctx.Err()
		},
	}
	prs := &fakePRCreator{}

	runner := &Runner{
		Client:             api,
		Git:                git,
		CLI:                cli,
		PRs:                prs,
		WorkspaceDir:       t.TempDir(),
		CancelPollInterval: 10 * time.Millisecond,
	}

	runner.ProcessJob(context.Background(), sampleJob())

	if git.pushedBranch != "" || len(prs.created) != 0 {
		t.Fatal("expected cancelled run not to push or open PR")
	}
	for _, u := range api.updates {
		if u.Status == sqlc.RemediationStatusFailed || u.Status == sqlc.RemediationStatusSucceeded {
			t.Fatalf("cancelled run should not overwrite terminal status with %q", u.Status)
		}
	}
}

func TestRunnerProcessJobStreamsAgentOutputWhileRunning(t *testing.T) {
	api := &fakeAPIClient{}
	git := &fakeGitOps{commitSHA: "abc1234"}
	job := sampleJob()
	var liveChunk string
	cli := &fakeCLIRunner{
		fn: func(ctx context.Context, req CLIRunRequest) (CLIRunResult, error) {
			_, _ = io.WriteString(req.Output, "upgrading lodash with "+job.GitHubToken+"\n")
			deadline := time.After(2 * time.Second)
			for liveChunk == "" {
				select {
				case <-deadline:
					return CLIRunResult{}, errors.New("no live log chunk before the agent finished")
				case <-time.After(5 * time.Millisecond):
				}
				api.mu.Lock()
				if len(api.logChunks) > 0 {
					liveChunk = api.logChunks[0].content
				}
				api.mu.Unlock()
			}
			_, _ = io.WriteString(req.Output, "final step without trailing newline")
			return CLIRunResult{OutputTail: "done"}, nil
		},
	}

	runner := &Runner{
		Client:             api,
		Git:                git,
		CLI:                cli,
		PRs:                &fakePRCreator{result: PRResult{URL: "https://github.com/acme/billing-api/pull/1", Number: 1}},
		WorkspaceDir:       t.TempDir(),
		CancelPollInterval: 10 * time.Millisecond,
	}

	runner.ProcessJob(context.Background(), job)

	if !strings.Contains(liveChunk, "upgrading lodash") {
		t.Fatalf("live log chunk = %q, want agent output", liveChunk)
	}
	if strings.Contains(liveChunk, job.GitHubToken) {
		t.Fatalf("live log chunk leaked the GitHub token: %q", liveChunk)
	}
	if len(api.logChunks) < 2 || api.logChunks[0].seq != 1 || api.logChunks[1].seq != 2 {
		t.Fatalf("expected sequential live + final flushed log chunks, got %+v", api.logChunks)
	}
	if !strings.Contains(api.logChunks[1].content, "final step without trailing newline") {
		t.Fatalf("expected trailing line to be flushed on completion, got %q", api.logChunks[1].content)
	}
}

func TestRunnerProcessJobFailsBeforeCloneWhenAgentCLIMissing(t *testing.T) {
	api := &fakeAPIClient{}
	git := &fakeGitOps{}
	cli := &fakeCLIRunner{
		preflightErr: errors.New(`coding agent CLI "claude" is not installed`),
		fn: func(_ context.Context, _ CLIRunRequest) (CLIRunResult, error) {
			t.Fatal("agent CLI must not run when preflight fails")
			return CLIRunResult{}, nil
		},
	}

	runner := &Runner{Client: api, Git: git, CLI: cli, PRs: &fakePRCreator{}, WorkspaceDir: t.TempDir()}
	runner.ProcessJob(context.Background(), sampleJob())

	if git.ensuredRepo {
		t.Fatal("expected no clone when the agent CLI is missing")
	}
	if len(api.updates) != 1 || api.updates[0].Status != sqlc.RemediationStatusFailed ||
		api.updates[0].ErrorMessage == nil || !strings.Contains(*api.updates[0].ErrorMessage, "not installed") {
		t.Fatalf("unexpected updates: %+v", api.updates)
	}
}

func TestRunnerProcessJobForwardsTelemetryOnSuccessAndFailure(t *testing.T) {
	inTok := int64(1200)
	outTok := int64(300)
	totTok := int64(1500)
	cost := 0.042

	t.Run("success", func(t *testing.T) {
		api := &fakeAPIClient{}
		prs := &fakePRCreator{result: PRResult{URL: "https://github.com/acme/billing-api/pull/9", Number: 9}}
		job := sampleJob()
		job.Agent.Model = nil
		cli := &fakeCLIRunner{
			fn: func(_ context.Context, _ CLIRunRequest) (CLIRunResult, error) {
				return CLIRunResult{
					OutputTail: "ok",
					Telemetry: RunTelemetry{
						Model: "claude-sonnet-4-6",
						Usage: &remediation.RunUsage{
							InputTokens:  &inTok,
							OutputTokens: &outTok,
							TotalTokens:  &totTok,
							CostUSD:      &cost,
						},
					},
				}, nil
			},
		}

		runner := &Runner{
			Client:       api,
			Git:          &fakeGitOps{commitSHA: "abc1234"},
			CLI:          cli,
			PRs:          prs,
			WorkspaceDir: t.TempDir(),
		}
		runner.ProcessJob(context.Background(), job)

		last := api.updates[len(api.updates)-1]
		if last.Status != sqlc.RemediationStatusSucceeded {
			t.Fatalf("final status = %s, want succeeded", last.Status)
		}
		if last.AgentModel == nil || *last.AgentModel != "claude-sonnet-4-6" {
			t.Fatalf("AgentModel = %v, want claude-sonnet-4-6", last.AgentModel)
		}
		if last.Usage == nil || last.Usage.CostUSD == nil || *last.Usage.CostUSD != cost ||
			last.Usage.TotalTokens == nil || *last.Usage.TotalTokens != totTok {
			t.Fatalf("unexpected Usage: %+v", last.Usage)
		}
		// PR body shows the effective model in Run details, but never leaks internal spend.
		if len(prs.created) != 1 {
			t.Fatalf("expected 1 PR created, got %d", len(prs.created))
		}
		if !strings.Contains(prs.created[0].Body, "`claude-sonnet-4-6`") {
			t.Fatalf("expected effective model in PR body:\n%s", prs.created[0].Body)
		}
		if strings.Contains(prs.created[0].Body, "0.042") || strings.Contains(prs.created[0].Body, "$") {
			t.Fatalf("PR body should not expose internal run cost:\n%s", prs.created[0].Body)
		}
	})

	t.Run("failure preserves usage", func(t *testing.T) {
		api := &fakeAPIClient{}
		cli := &fakeCLIRunner{
			fn: func(_ context.Context, _ CLIRunRequest) (CLIRunResult, error) {
				return CLIRunResult{
					OutputTail: "partial output",
					Telemetry: RunTelemetry{
						Model: "claude-opus-4-6",
						Usage: &remediation.RunUsage{
							InputTokens:  &inTok,
							OutputTokens: &outTok,
							TotalTokens:  &totTok,
							CostUSD:      &cost,
						},
					},
				}, errors.New("exit status 1")
			},
		}

		runner := &Runner{
			Client:       api,
			Git:          &fakeGitOps{},
			CLI:          cli,
			PRs:          &fakePRCreator{},
			WorkspaceDir: t.TempDir(),
		}
		runner.ProcessJob(context.Background(), sampleJob())

		last := api.updates[len(api.updates)-1]
		if last.Status != sqlc.RemediationStatusFailed {
			t.Fatalf("final status = %s, want failed", last.Status)
		}
		if last.AgentModel == nil || *last.AgentModel != "claude-opus-4-6" {
			t.Fatalf("AgentModel = %v, want claude-opus-4-6", last.AgentModel)
		}
		if last.Usage == nil || last.Usage.CostUSD == nil || *last.Usage.CostUSD != cost {
			t.Fatalf("expected failure update to preserve usage, got %+v", last.Usage)
		}
	})
}

func TestRunnerProcessJobPersistsStructuredReportAndStageMarkers(t *testing.T) {
	api := &fakeAPIClient{}
	git := &fakeGitOps{
		commitSHA: "deadbeef123",
		diffStats: []FileStat{{Path: "package.json", Added: 2, Deleted: 1}},
	}
	cli := &fakeCLIRunner{
		fn: func(_ context.Context, req CLIRunRequest) (CLIRunResult, error) {
			if err := os.MkdirAll(req.WorktreeDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(req.WorktreeDir, remediation.ReportFileName), []byte(`{
				"summary": "Upgraded lodash to 4.17.21.",
				"approach": "Bumped dependency in package.json.",
				"packages": [{"name":"lodash","from":"4.17.20","to":"4.17.21","status":"fixed"}],
				"files": [{"path":"package.json","summary":"Updated lodash version"}],
				"checks": [{"command":"npm test","result":"passed","details":"12 tests passed"}],
				"followUps": ["Monitor next deploy"]
			}`), 0o600); err != nil {
				t.Fatal(err)
			}
			_, _ = io.WriteString(req.Output, "done\n")
			return CLIRunResult{OutputTail: "done"}, nil
		},
	}

	runner := &Runner{
		Client:       api,
		Git:          git,
		CLI:          cli,
		PRs:          &fakePRCreator{result: PRResult{URL: "https://github.com/acme/billing-api/pull/12", Number: 12}},
		WorkspaceDir: t.TempDir(),
	}
	runner.ProcessJob(context.Background(), sampleJob())

	last := api.updates[len(api.updates)-1]
	if last.Status != sqlc.RemediationStatusSucceeded {
		t.Fatalf("final status = %s, want succeeded", last.Status)
	}
	if last.Report == nil || last.Report.Summary != "Upgraded lodash to 4.17.21." ||
		len(last.Report.Packages) != 1 || len(last.Report.Files) != 1 ||
		last.Report.Files[0].Added != 2 || last.Report.Files[0].Summary != "Updated lodash version" ||
		len(last.Report.Checks) != 1 || len(last.Report.FollowUps) != 1 {
		t.Fatalf("unexpected structured report: %+v", last.Report)
	}

	var allLogs strings.Builder
	for _, c := range api.logChunks {
		allLogs.WriteString(c.content)
	}
	for _, want := range []string{`"warden_stage"`, `"Prepared workspace"`, `"Starting coding agent"`, `"Verifying changes"`, `"Opening pull request"`, `"Pull request opened"`} {
		if !strings.Contains(allLogs.String(), want) {
			t.Fatalf("expected stage marker %s in log stream:\n%s", want, allLogs.String())
		}
	}
}
