package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"warden/api/internal/remediation"
	"warden/api/internal/sbom"
	"warden/api/internal/store/sqlc"
)

const (
	defaultPollInterval   = 5 * time.Second
	defaultCancelPollFreq = 5 * time.Second
)

type Runner struct {
	Client               APIClient
	Git                  GitOps
	CLI                  CLIRunner
	PRs                  PRCreator
	WorkspaceDir         string
	PollInterval         time.Duration
	CancelPollInterval   time.Duration
	KeepFailedWorkspaces bool
	VerifyWithTrivy      bool
	Scans                *ScanRunner
	Logger               *slog.Logger
}

func (r *Runner) logger() *slog.Logger {
	if r.Logger != nil {
		return r.Logger
	}
	return slog.Default()
}

func (r *Runner) pollInterval() time.Duration {
	if r.PollInterval > 0 {
		return r.PollInterval
	}
	return defaultPollInterval
}

func (r *Runner) cancelPollInterval() time.Duration {
	if r.CancelPollInterval > 0 {
		return r.CancelPollInterval
	}
	return defaultCancelPollFreq
}

// Run polls the Warden API for queued remediation jobs and processes them sequentially until ctx is cancelled.
func (r *Runner) Run(ctx context.Context) error {
	log := r.logger()
	log.Info("Warden remediation worker started",
		"workspaceDir", r.WorkspaceDir,
		"pollInterval", r.pollInterval().String(),
		"detectedCLIs", DetectAvailableCLIs(),
	)

	timer := time.NewTimer(0)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Info("Warden remediation worker stopping")
			return nil
		case <-timer.C:
			job, err := r.Client.ClaimNext(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				log.Error("failed to claim remediation job", "error", err)
				timer.Reset(r.pollInterval())
				continue
			}
			if job == nil {
				if r.Scans != nil && r.Scans.PollOnce(ctx) {
					timer.Reset(0)
					continue
				}
				timer.Reset(r.pollInterval())
				continue
			}

			r.ProcessJob(ctx, job)
			// Immediately check for another queued job before sleeping.
			timer.Reset(0)
		}
	}
}

// ProcessJob executes a single claimed remediation job end-to-end inside an isolated git worktree.
func (r *Runner) ProcessJob(ctx context.Context, job *remediation.ClaimedJob) {
	log := r.logger().With("runId", job.RunID, "project", job.ProjectName, "branch", job.BranchName)
	bareRepoDir, worktreeDir, logFile := WorkspacePaths(r.WorkspaceDir, job.OrgSlug, job.GroupSlug, job.ProjectSlug, job.RunID)

	var (
		cancelled atomic.Bool
		logTail   string
		telemetry RunTelemetry
		failed    bool
	)

	applyTelemetry := func(p *ProgressPayload) {
		if m := strings.TrimSpace(telemetry.Model); m != "" {
			p.AgentModel = &m
		}
		if telemetry.Usage != nil {
			p.Usage = telemetry.Usage
		}
	}

	reportFailure := func(err error) {
		failed = true
		if cancelled.Load() {
			log.Info("remediation run cancelled by user")
			return
		}
		msg := SanitizeToken(err.Error(), job.GitHubToken)
		log.Error("remediation run failed", "error", msg)
		payload := ProgressPayload{
			Status:       sqlc.RemediationStatusFailed,
			ErrorMessage: &msg,
		}
		if logTail != "" {
			sanitizedLog := SanitizeToken(logTail, job.GitHubToken)
			payload.LogTail = &sanitizedLog
		}
		applyTelemetry(&payload)
		updateCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if uerr := r.Client.UpdateProgress(updateCtx, job.RunID, payload); uerr != nil {
			log.Error("failed to report failure status", "error", uerr)
		}
	}

	if err := r.CLI.Preflight(job.Agent); err != nil {
		reportFailure(err)
		return
	}

	// Report workspace path right away so users can inspect where the run executes.
	wsPath := worktreeDir
	_ = r.Client.UpdateProgress(ctx, job.RunID, ProgressPayload{
		Status:        sqlc.RemediationStatusCloning,
		WorkspacePath: &wsPath,
	})

	baseBranch := strings.TrimSpace(job.BaseBranch)
	if baseBranch == "" {
		resolved, err := r.Git.ResolveDefaultBranch(ctx, job.RepoURL, job.GitHubToken)
		if err != nil {
			reportFailure(fmt.Errorf("resolve default branch: %w", err))
			return
		}
		baseBranch = resolved
		job.BaseBranch = baseBranch
	}

	var author CommitIdentity
	if job.CommitAuthor != nil {
		author = CommitIdentity(*job.CommitAuthor)
	} else {
		resolved, err := r.PRs.ResolveCommitIdentity(ctx, job.GitHubToken)
		if err != nil {
			reportFailure(fmt.Errorf("resolve commit author from GitHub token: %w", err))
			return
		}
		author = resolved
	}

	if err := r.Git.EnsureBareRepo(ctx, bareRepoDir, job.RepoURL, job.GitHubToken); err != nil {
		reportFailure(fmt.Errorf("prepare bare repo cache: %w", err))
		return
	}
	if err := r.Git.CreateWorktree(ctx, bareRepoDir, worktreeDir, baseBranch, job.BranchName); err != nil {
		reportFailure(fmt.Errorf("create git worktree: %w", err))
		return
	}
	defer func() {
		if failed && r.KeepFailedWorkspaces {
			log.Info("retaining failed worktree for inspection", "workspace", worktreeDir)
			return
		}
		cleanCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := r.Git.RemoveWorktree(cleanCtx, bareRepoDir, worktreeDir); err != nil {
			log.Warn("failed to clean up worktree", "workspace", worktreeDir, "error", err)
		}
	}()

	_ = r.Client.UpdateProgress(ctx, job.RunID, ProgressPayload{
		Status:        sqlc.RemediationStatusRunning,
		BaseBranch:    baseBranch,
		BranchName:    job.BranchName,
		WorkspacePath: &wsPath,
	})

	timeoutSec := job.Agent.TimeoutSeconds
	if timeoutSec <= 0 {
		timeoutSec = 900
	}
	jobCtx, cancelJob := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancelJob()

	// Poll the API while the agent is running so user cancellations terminate the CLI promptly,
	// and stream compacted log chunks incrementally so the full run history survives completion.
	logStream := NewLogStream()
	var (
		logSendMu    sync.Mutex
		nextLogSeq   int32 = 1
		pendingChunk string
	)
	emitStage := func(label, detail string) {
		ev := map[string]string{
			"type":  "warden_stage",
			"label": label,
		}
		if trimmed := strings.TrimSpace(detail); trimmed != "" {
			ev["detail"] = trimmed
		}
		if line, err := json.Marshal(ev); err == nil {
			_, _ = logStream.Write(append(line, '\n'))
		}
	}
	flushLogs := func(flushCtx context.Context) {
		logSendMu.Lock()
		defer logSendMu.Unlock()
		for {
			if pendingChunk == "" {
				pendingChunk = logStream.DrainBatch(defaultDrainBatchBytes)
				if pendingChunk == "" {
					return
				}
			}
			sanitized := SanitizeToken(pendingChunk, job.GitHubToken)
			if err := r.Client.AppendLog(flushCtx, job.RunID, nextLogSeq, sanitized); err != nil {
				log.Warn("failed to append remediation log chunk", "seq", nextLogSeq, "error", err)
				return
			}
			nextLogSeq++
			pendingChunk = ""
		}
	}

	emitStage("Prepared workspace", fmt.Sprintf("%s → %s", job.BranchName, baseBranch))
	agentDetail := strings.TrimSpace(job.Agent.Binary)
	if job.Agent.Model != nil && strings.TrimSpace(*job.Agent.Model) != "" {
		agentDetail += " · " + strings.TrimSpace(*job.Agent.Model)
	}
	emitStage("Starting coding agent", agentDetail)

	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		ticker := time.NewTicker(r.cancelPollInterval())
		defer ticker.Stop()
		for {
			select {
			case <-jobCtx.Done():
				return
			case <-ticker.C:
				status, err := r.Client.GetStatus(jobCtx, job.RunID)
				if err == nil && status == sqlc.RemediationStatusCancelled {
					cancelled.Store(true)
					cancelJob()
					return
				}
				flushLogs(jobCtx)
			}
		}
	}()

	cliRes, err := r.CLI.Run(jobCtx, CLIRunRequest{
		Agent:       job.Agent,
		WorktreeDir: worktreeDir,
		LogFile:     logFile,
		Prompt:      job.Prompt + "\n" + remediation.TimeBudgetSection(timeoutSec),
		Output:      logStream,
	})
	cancelJob()
	<-watchDone

	// Flush any trailing lines after the CLI exits using a fresh context so timeouts/cancellations
	// still persist the final chunks.
	logStream.Flush()
	finalLogCtx, cancelFinalLog := context.WithTimeout(context.Background(), 15*time.Second)
	flushLogs(finalLogCtx)
	cancelFinalLog()

	logTail = cliRes.OutputTail
	telemetry = cliRes.Telemetry
	if m := strings.TrimSpace(telemetry.Model); m != "" {
		job.Agent.Model = &m
	}
	if cancelled.Load() {
		log.Info("stopping remediation run after cancellation")
		return
	}
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(jobCtx.Err(), context.DeadlineExceeded) {
			reportFailure(fmt.Errorf("agent timed out after %ds", timeoutSec))
			return
		}
		reportFailure(err)
		return
	}

	// Re-check cancellation before committing or pushing.
	if status, serr := r.Client.GetStatus(ctx, job.RunID); serr == nil && status == sqlc.RemediationStatusCancelled {
		cancelled.Store(true)
		return
	}

	sanitizedLog := SanitizeToken(logTail, job.GitHubToken)
	emitStage("Verifying changes", "")
	flushLogs(ctx)
	verifyingPayload := ProgressPayload{
		Status:  sqlc.RemediationStatusVerifying,
		LogTail: &sanitizedLog,
	}
	applyTelemetry(&verifyingPayload)
	_ = r.Client.UpdateProgress(ctx, job.RunID, verifyingPayload)

	// Read the report before committing: ReadAgentReport deletes the file so it never lands in the PR.
	report, reportErr := ReadAgentReport(worktreeDir)
	if reportErr != nil {
		log.Warn("ignoring invalid agent report", "error", reportErr)
	}
	report = report.sanitized(job.GitHubToken)

	commitMsg := BuildPRTitle(job)
	commitSHA, err := r.Git.CommitChanges(ctx, worktreeDir, baseBranch, commitMsg, author)
	if errors.Is(err, ErrNoChanges) && report.justifiesNoChanges() {
		summary := report.noChangesSummary()
		emitStage("Finished without changes", "")
		flushLogs(ctx)
		noChangesPayload := ProgressPayload{
			Status:     sqlc.RemediationStatusNoChanges,
			BaseBranch: baseBranch,
			BranchName: job.BranchName,
			Summary:    &summary,
			LogTail:    &sanitizedLog,
			Report:     buildRunReport(report, nil, ""),
		}
		applyTelemetry(&noChangesPayload)
		if uerr := r.Client.UpdateProgress(ctx, job.RunID, noChangesPayload); uerr != nil {
			log.Error("failed to report no-changes status", "error", uerr)
			return
		}
		log.Info("remediation finished without changes")
		return
	}
	if err != nil {
		reportFailure(err)
		return
	}

	fileStats, statErr := r.Git.DiffNumstat(ctx, worktreeDir, baseBranch)
	if statErr != nil {
		log.Warn("failed to collect diff stats for the PR description", "error", statErr)
	}

	trivyNote := ""
	// The Trivy check looks up a single package, so it does not apply to project-wide runs.
	if r.VerifyWithTrivy && job.ScopeType != sqlc.RemediationScopeTypeProject {
		trivyNote = verifyWorktreeWithTrivy(ctx, worktreeDir, job.PackageKey)
		if trivyNote != "" {
			emitStage("Trivy verification", strings.TrimPrefix(trivyNote, "Trivy lockfile scan: "))
		}
	}

	emitStage("Opening pull request", fmt.Sprintf("%s · %s", commitSHA[:min(7, len(commitSHA))], job.BranchName))
	flushLogs(ctx)

	_ = r.Client.UpdateProgress(ctx, job.RunID, ProgressPayload{
		Status:    sqlc.RemediationStatusOpeningPr,
		CommitSHA: &commitSHA,
	})

	// GitHub App installation tokens last one hour, which a long agent run can outlive.
	if job.GitHubTokenExpiresAt != nil {
		fresh, err := r.Client.RefreshGitHubToken(ctx, job.RunID)
		if err != nil {
			reportFailure(fmt.Errorf("refresh GitHub App token: %w", err))
			return
		}
		job.GitHubToken = fresh
	}

	if err := r.Git.PushBranch(ctx, worktreeDir, job.RepoURL, job.BranchName, job.GitHubToken); err != nil {
		reportFailure(fmt.Errorf("push remediation branch: %w", err))
		return
	}

	prSummary := SanitizeToken(cliRes.Summary, job.GitHubToken)
	if report != nil && strings.TrimSpace(report.Summary) != "" {
		prSummary = strings.TrimSpace(report.Summary)
	}
	prRes, err := r.PRs.CreatePR(ctx, CreatePRInput{
		Owner: job.RepoOwner,
		Repo:  job.RepoName,
		Token: job.GitHubToken,
		Title: BuildPRTitle(job),
		Head:  job.BranchName,
		Base:  baseBranch,
		Body: BuildPRBody(job, PRBodyInput{
			Report:      report,
			Files:       fileStats,
			TrivyNote:   trivyNote,
			AgentOutput: SanitizeToken(cliRes.Summary, job.GitHubToken),
		}),
		Draft: job.OpenAsDraft,
	})
	if err != nil {
		reportFailure(fmt.Errorf("open GitHub pull request: %w", err))
		return
	}

	prURL := prRes.URL
	prNumber := prRes.Number
	summary := prSummary
	if summary == "" {
		summary = fmt.Sprintf("Committed %s and opened PR #%d.", commitSHA[:min(7, len(commitSHA))], prNumber)
	}

	emitStage("Pull request opened", fmt.Sprintf("PR #%d", prNumber))
	flushLogs(ctx)

	succeededPayload := ProgressPayload{
		Status:     sqlc.RemediationStatusSucceeded,
		BaseBranch: baseBranch,
		BranchName: job.BranchName,
		CommitSHA:  &commitSHA,
		PRURL:      &prURL,
		PRNumber:   &prNumber,
		Summary:    &summary,
		LogTail:    &sanitizedLog,
		Report:     buildRunReport(report, fileStats, trivyNote),
	}
	applyTelemetry(&succeededPayload)
	if err := r.Client.UpdateProgress(ctx, job.RunID, succeededPayload); err != nil {
		log.Error("failed to report succeeded status", "prUrl", prURL, "error", err)
		return
	}

	log.Info("remediation PR opened", "prUrl", prURL, "prNumber", prNumber, "commitSha", commitSHA)
}

func verifyWorktreeWithTrivy(ctx context.Context, worktreeDir, packageKey string) string {
	if _, err := exec.LookPath("trivy"); err != nil {
		return ""
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	cmd := exec.CommandContext(
		cmdCtx,
		"trivy",
		"fs", "--quiet", "--scanners", "", "--include-dev-deps", "--list-all-pkgs", "--format", "json", worktreeDir,
	)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return ""
	}

	var report sbom.TrivyReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		return ""
	}
	components := sbom.ParseTrivyReport(report)
	ecoFilter, pkgName, hasSep := strings.Cut(packageKey, ":")
	if !hasSep {
		pkgName = packageKey
		ecoFilter = ""
	}

	versions := make([]string, 0)
	for _, c := range components {
		if !strings.EqualFold(c.Name, pkgName) {
			continue
		}
		if ecoFilter != "" && !strings.EqualFold(c.Ecosystem, ecoFilter) {
			continue
		}
		if !slices.Contains(versions, c.Version) {
			versions = append(versions, c.Version)
		}
	}
	slices.Sort(versions)

	if len(versions) == 0 {
		return fmt.Sprintf("Trivy lockfile scan: `%s` is no longer present in the dependency inventory.", pkgName)
	}
	formatted := make([]string, len(versions))
	for i, v := range versions {
		formatted[i] = "`" + v + "`"
	}
	return fmt.Sprintf("Trivy lockfile scan: `%s` now resolves to %s.", pkgName, strings.Join(formatted, ", "))
}
