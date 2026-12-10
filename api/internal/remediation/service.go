package remediation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"warden/api/internal/crypto"
	"warden/api/internal/githubapp"
	"warden/api/internal/pull"
	"warden/api/internal/store"
	"warden/api/internal/store/sqlc"
)

var (
	ErrProjectNotFound        = errors.New("project not found")
	ErrFindingNotFound        = errors.New("open finding not found")
	ErrInvalidScope           = errors.New("invalid remediation scope")
	ErrRunConflict            = errors.New("a remediation run is already active for this package")
	ErrProjectRunConflict     = errors.New("a project-wide remediation run conflicts with another active run in this project")
	ErrMissingRepo            = errors.New("project has no repository configured")
	ErrUnsupportedHost        = errors.New("automated pull requests are currently supported only for github.com repositories")
	ErrMissingWriteCredential = errors.New("project has no read_write GitHub credential configured")
	ErrEncryptionNotReady     = errors.New("ENCRYPTION_KEY is not configured on the server")
	ErrMissingAgentProfile    = errors.New("no enabled coding agent profile configured")
	ErrAgentProfileDisabled   = errors.New("selected coding agent profile is disabled")
	ErrRunNotFound            = errors.New("remediation run not found")
	ErrRunNotCancellable      = errors.New("remediation run is no longer active")
	ErrRunNotActive           = errors.New("remediation run is not in progress")
	ErrGitHubAppToken         = errors.New("failed to create GitHub App installation token")
	ErrInvalidStatus          = errors.New("invalid remediation status transition")
	ErrInvalidLogChunk        = errors.New("invalid remediation log chunk")
)

const (
	maxLogTailBytes     = 64 * 1024
	maxLogChunkBytes    = 256 * 1024
	maxRunTotalLogBytes = 4 * 1024 * 1024
	maxRunReportBytes   = 256 * 1024
)

// ProjectScopePackageKey is stored as package_key on project-scoped runs so the active-run
// unique index also limits each project to one project-wide run at a time.
const ProjectScopePackageKey = "*"

type Service struct {
	store      *store.Store
	secrets    *crypto.SecretBox
	githubApps *githubapp.Client
	onUpdate   func(orgID uuid.UUID, projectID uuid.UUID)
}

func NewService(st *store.Store, secrets *crypto.SecretBox, githubApps *githubapp.Client) *Service {
	return &Service{
		store:      st,
		secrets:    secrets,
		githubApps: githubApps,
	}
}

func (s *Service) SetOnUpdate(fn func(orgID uuid.UUID, projectID uuid.UUID)) {
	s.onUpdate = fn
}

func (s *Service) notify(orgID, projectID uuid.UUID) {
	if s.onUpdate != nil {
		s.onUpdate(orgID, projectID)
	}
}

type TriggerInput struct {
	ProjectID      uuid.UUID
	TriggeredByID  *uuid.UUID
	ScopeType      sqlc.RemediationScopeType
	FindingID      *uuid.UUID
	PackageKey     *string
	AgentProfileID *uuid.UUID
	BaseBranch     *string
	OpenAsDraft    *bool
}

type RunUsage struct {
	InputTokens      *int64   `json:"inputTokens,omitempty"`
	OutputTokens     *int64   `json:"outputTokens,omitempty"`
	CacheReadTokens  *int64   `json:"cacheReadTokens,omitempty"`
	CacheWriteTokens *int64   `json:"cacheWriteTokens,omitempty"`
	TotalTokens      *int64   `json:"totalTokens,omitempty"`
	CostUSD          *float64 `json:"costUsd,omitempty"`
}

type RunReport struct {
	Summary   string             `json:"summary,omitempty"`
	Approach  string             `json:"approach,omitempty"`
	Packages  []RunReportPackage `json:"packages,omitempty"`
	Files     []RunReportFile    `json:"files,omitempty"`
	Checks    []RunReportCheck   `json:"checks,omitempty"`
	FollowUps []string           `json:"followUps,omitempty"`
	TrivyNote string             `json:"trivyNote,omitempty"`
}

type RunReportPackage struct {
	Name   string `json:"name"`
	From   string `json:"from"`
	To     string `json:"to"`
	Status string `json:"status"`
	Note   string `json:"note,omitempty"`
}

type RunReportFile struct {
	Path    string `json:"path"`
	Added   int    `json:"added,omitempty"`
	Deleted int    `json:"deleted,omitempty"`
	Binary  bool   `json:"binary,omitempty"`
	Summary string `json:"summary,omitempty"`
}

type RunReportCheck struct {
	Command string `json:"command"`
	Result  string `json:"result"`
	Details string `json:"details,omitempty"`
}

type RunFinding struct {
	ID             uuid.UUID          `json:"id"`
	AdvisoryID     string             `json:"advisoryId"`
	Title          string             `json:"title"`
	Severity       sqlc.Severity      `json:"severity"`
	InKEV          bool               `json:"inKev"`
	Status         sqlc.FindingStatus `json:"status"`
	Ecosystem      string             `json:"ecosystem"`
	PackageName    string             `json:"packageName"`
	PackageVersion string             `json:"packageVersion"`
	FixedVersion   *string            `json:"fixedVersion"`
}

type RunDetail struct {
	Run              sqlc.RemediationRun
	ProjectName      string
	ProjectGroupID   uuid.UUID
	AgentProfileName *string
	// AgentProfileModel, Preset, and CLIBinary are the profile's current values; use Agent()
	// for what the run executed with.
	AgentProfileModel     *string
	AgentProfilePreset    *sqlc.AgentPreset
	AgentProfileCLIBinary *string
	TriggeredByName       *string
	TriggeredByEmail      *string
	FindingIDs            []uuid.UUID
	Findings              []RunFinding
}

// ClaimedJob is the self-contained job payload handed to an authenticated worker.
type ClaimedJob struct {
	RunID          uuid.UUID `json:"runId"`
	OrganizationID uuid.UUID `json:"organizationId"`
	ProjectID      uuid.UUID `json:"projectId"`
	ProjectName    string    `json:"projectName"`
	OrgSlug        string    `json:"orgSlug"`
	GroupSlug      string    `json:"groupSlug"`
	ProjectSlug    string    `json:"projectSlug"`
	RepoURL        string    `json:"repoUrl"`
	RepoOwner      string    `json:"repoOwner"`
	RepoName       string    `json:"repoName"`
	GitHubToken    string    `json:"githubToken"`
	// GitHubTokenExpiresAt is set for GitHub App installation tokens, which the worker must
	// refresh before pushing because agent runs can outlive them.
	GitHubTokenExpiresAt *time.Time `json:"githubTokenExpiresAt,omitempty"`
	// CommitAuthor is set when the commit identity is known up front (the GitHub App's bot).
	// Otherwise the worker commits as the owner of the GitHub token.
	CommitAuthor *CommitAuthor             `json:"commitAuthor,omitempty"`
	ScopeType    sqlc.RemediationScopeType `json:"scopeType"`
	PackageKey   string                    `json:"packageKey"`
	BaseBranch   string                    `json:"baseBranch"`
	BranchName   string                    `json:"branchName"`
	OpenAsDraft  bool                      `json:"openAsDraft"`
	Prompt       string                    `json:"prompt"`
	Agent        ClaimedAgentConfig        `json:"agent"`
	FindingIDs   []uuid.UUID               `json:"findingIds"`
	Findings     []ClaimedFinding          `json:"findings"`
}

type CommitAuthor struct {
	Name  string `json:"name"`
	Email string `json:"email"`
}

// ClaimedFinding carries the advisory details the worker shows in the pull request description.
type ClaimedFinding struct {
	FindingID    uuid.UUID     `json:"findingId"`
	AdvisoryID   string        `json:"advisoryId"`
	Title        string        `json:"title"`
	Severity     sqlc.Severity `json:"severity"`
	InKEV        bool          `json:"inKev"`
	SourceURL    *string       `json:"sourceUrl"`
	PackageName  string        `json:"packageName"`
	Ecosystem    string        `json:"ecosystem"`
	Version      string        `json:"version"`
	FixedVersion *string       `json:"fixedVersion"`
}

type ClaimedAgentConfig struct {
	ID             uuid.UUID        `json:"id"`
	Name           string           `json:"name"`
	Preset         sqlc.AgentPreset `json:"preset"`
	Binary         string           `json:"binary"`
	Model          *string          `json:"model"`
	ExtraArgs      []string         `json:"extraArgs"`
	TimeoutSeconds int32            `json:"timeoutSeconds"`
}

type ProgressUpdate struct {
	Status        sqlc.RemediationStatus
	BaseBranch    string
	BranchName    string
	WorkspacePath *string
	CommitSHA     *string
	PRURL         *string
	PRNumber      *int32
	Summary       *string
	ErrorMessage  *string
	LogTail       *string
	AgentModel    *string
	Usage         *RunUsage
	Report        *RunReport
}

func (s *Service) resolveWriteCredential(ctx context.Context, proj sqlc.Project) (sqlc.GetGitCredentialByIDAndOrgRow, error) {
	if proj.RemediationGitCredentialID != nil {
		cred, err := s.store.Queries.GetGitCredentialByIDAndOrg(ctx, sqlc.GetGitCredentialByIDAndOrgParams{
			ID:             *proj.RemediationGitCredentialID,
			OrganizationID: proj.OrganizationID,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return sqlc.GetGitCredentialByIDAndOrgRow{}, ErrMissingWriteCredential
		}
		if err != nil {
			return sqlc.GetGitCredentialByIDAndOrgRow{}, err
		}
		if cred.AccessScope != sqlc.GitAccessScopeReadWrite {
			return sqlc.GetGitCredentialByIDAndOrgRow{}, ErrMissingWriteCredential
		}
		return cred, nil
	}

	if proj.GitCredentialID != nil {
		cred, err := s.store.Queries.GetGitCredentialByIDAndOrg(ctx, sqlc.GetGitCredentialByIDAndOrgParams{
			ID:             *proj.GitCredentialID,
			OrganizationID: proj.OrganizationID,
		})
		if err == nil && cred.AccessScope == sqlc.GitAccessScopeReadWrite {
			return cred, nil
		}
	}

	return sqlc.GetGitCredentialByIDAndOrgRow{}, ErrMissingWriteCredential
}

func (s *Service) resolveAgentProfile(ctx context.Context, orgID uuid.UUID, requestedID, projectDefaultID *uuid.UUID) (sqlc.AgentProfile, error) {
	if requestedID != nil {
		ap, err := s.store.Queries.GetAgentProfileByIDAndOrg(ctx, sqlc.GetAgentProfileByIDAndOrgParams{
			ID:             *requestedID,
			OrganizationID: orgID,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return sqlc.AgentProfile{}, ErrMissingAgentProfile
		}
		if err != nil {
			return sqlc.AgentProfile{}, err
		}
		if !ap.Enabled {
			return sqlc.AgentProfile{}, ErrAgentProfileDisabled
		}
		return ap, nil
	}

	if projectDefaultID != nil {
		ap, err := s.store.Queries.GetAgentProfileByIDAndOrg(ctx, sqlc.GetAgentProfileByIDAndOrgParams{
			ID:             *projectDefaultID,
			OrganizationID: orgID,
		})
		if err == nil && ap.Enabled {
			return ap, nil
		}
	}

	ap, err := s.store.Queries.GetDefaultAgentProfileByOrg(ctx, orgID)
	if errors.Is(err, pgx.ErrNoRows) {
		return sqlc.AgentProfile{}, ErrMissingAgentProfile
	}
	if err != nil {
		return sqlc.AgentProfile{}, err
	}
	return ap, nil
}

// Trigger validates prerequisites, builds the server-side prompt, and queues a remediation run.
func (s *Service) Trigger(ctx context.Context, in TriggerInput) (RunDetail, error) {
	switch in.ScopeType {
	case sqlc.RemediationScopeTypeFinding, sqlc.RemediationScopeTypePackage, sqlc.RemediationScopeTypeProject:
	default:
		return RunDetail{}, ErrInvalidScope
	}
	if in.ScopeType == sqlc.RemediationScopeTypeFinding && in.FindingID == nil {
		return RunDetail{}, ErrInvalidScope
	}
	if in.ScopeType == sqlc.RemediationScopeTypePackage && in.FindingID == nil && (in.PackageKey == nil || strings.TrimSpace(*in.PackageKey) == "") {
		return RunDetail{}, ErrInvalidScope
	}

	proj, err := s.store.Queries.GetProjectByID(ctx, in.ProjectID)
	if errors.Is(err, pgx.ErrNoRows) {
		return RunDetail{}, ErrProjectNotFound
	}
	if err != nil {
		return RunDetail{}, err
	}

	repoURL, ok := pull.ResolveRepoURL(proj.RepoRef)
	if !ok {
		return RunDetail{}, ErrMissingRepo
	}
	if _, _, ok := ParseGitHubOwnerRepo(repoURL); !ok {
		return RunDetail{}, ErrUnsupportedHost
	}

	if s.secrets == nil || !s.secrets.Configured() {
		return RunDetail{}, ErrEncryptionNotReady
	}
	if _, err := s.resolveWriteCredential(ctx, proj); err != nil {
		return RunDetail{}, err
	}

	agentProfile, err := s.resolveAgentProfile(ctx, proj.OrganizationID, in.AgentProfileID, proj.DefaultAgentProfileID)
	if err != nil {
		return RunDetail{}, err
	}

	var rows []sqlc.ListEnrichedOpenFindingsForRemediationRow
	switch in.ScopeType {
	case sqlc.RemediationScopeTypeFinding:
		rows, err = s.store.Queries.ListEnrichedOpenFindingsForRemediation(ctx, sqlc.ListEnrichedOpenFindingsForRemediationParams{
			ProjectID: proj.ID,
			FindingID: in.FindingID,
		})
	case sqlc.RemediationScopeTypePackage:
		pkgKey := ""
		if in.PackageKey != nil {
			pkgKey = strings.TrimSpace(*in.PackageKey)
		}
		if pkgKey == "" && in.FindingID != nil {
			f, ferr := s.store.Queries.GetFindingByID(ctx, *in.FindingID)
			if errors.Is(ferr, pgx.ErrNoRows) || (ferr == nil && f.ProjectID != proj.ID) {
				return RunDetail{}, ErrFindingNotFound
			}
			if ferr != nil {
				return RunDetail{}, ferr
			}
			pkgKey = f.PackageKey
		}
		rows, err = s.store.Queries.ListEnrichedOpenFindingsForRemediation(ctx, sqlc.ListEnrichedOpenFindingsForRemediationParams{
			ProjectID:  proj.ID,
			PackageKey: &pkgKey,
		})
	case sqlc.RemediationScopeTypeProject:
		rows, err = s.store.Queries.ListEnrichedOpenFindingsForRemediation(ctx, sqlc.ListEnrichedOpenFindingsForRemediationParams{
			ProjectID: proj.ID,
		})
	}
	if err != nil {
		return RunDetail{}, err
	}
	if len(rows) == 0 {
		return RunDetail{}, ErrFindingNotFound
	}

	contexts := make([]FindingContext, 0, len(rows))
	findingIDs := make([]uuid.UUID, 0, len(rows))
	for _, r := range rows {
		contexts = append(contexts, FindingContext{
			FindingID:    r.ID,
			ProjectName:  proj.Name,
			RepoRef:      proj.RepoRef,
			PackageKey:   r.PackageKey,
			PackageName:  r.PkgName,
			Ecosystem:    r.Ecosystem,
			Version:      r.PkgVersion,
			FixedVersion: r.FixedVersion,
			Direct:       r.IsDirect,
			Dev:          r.IsDev,
			IntroducedBy: r.IntroducedBy,
			ManifestPath: r.ManifestPath,
			AdvisoryID:   r.CanonicalID,
			Aliases:      r.Aliases,
			Title:        r.AdvTitle,
			Summary:      r.AdvSummary,
			Severity:     r.Severity,
			CVSSScore:    r.CvssScore,
			EPSS:         r.Epss,
			InKEV:        r.InKev,
			DueAt:        r.DueAt,
			SourceURL:    r.SourceUrl,
		})
		findingIDs = append(findingIDs, r.ID)
	}

	var prompt string
	switch in.ScopeType {
	case sqlc.RemediationScopeTypeFinding:
		prompt = BuildFindingPrompt(contexts[0])
	case sqlc.RemediationScopeTypePackage:
		prompt = BuildPackagePrompt(proj.Name, proj.RepoRef, contexts)
	case sqlc.RemediationScopeTypeProject:
		prompt = BuildProjectPrompt(proj.Name, proj.RepoRef, contexts)
	}

	baseBranch := ""
	if in.BaseBranch != nil && strings.TrimSpace(*in.BaseBranch) != "" {
		baseBranch = strings.TrimSpace(*in.BaseBranch)
	} else if proj.DefaultBaseBranch != nil {
		baseBranch = strings.TrimSpace(*proj.DefaultBaseBranch)
	}

	openAsDraft := proj.OpenPrAsDraft
	if in.OpenAsDraft != nil {
		openAsDraft = *in.OpenAsDraft
	}

	runID := uuid.New()
	branchName := BuildBranchName(proj.BranchPrefix, contexts[0].PackageName, runID)
	pkgKey := contexts[0].PackageKey
	if in.ScopeType == sqlc.RemediationScopeTypeProject {
		branchName = BuildBranchName(proj.BranchPrefix, "all-deps", runID)
		pkgKey = ProjectScopePackageKey
	}

	var created sqlc.RemediationRun
	err = s.store.WithTx(ctx, func(q *sqlc.Queries) error {
		// The project row lock serializes triggers so the cross-scope check below cannot race.
		if _, err := q.LockProjectForUpdate(ctx, proj.ID); err != nil {
			return err
		}
		conflict, err := q.HasActiveRemediationScopeConflict(ctx, sqlc.HasActiveRemediationScopeConflictParams{
			ProjectID:    proj.ID,
			ProjectScope: in.ScopeType == sqlc.RemediationScopeTypeProject,
		})
		if err != nil {
			return err
		}
		if conflict {
			return ErrProjectRunConflict
		}

		created, err = q.CreateRemediationRun(ctx, sqlc.CreateRemediationRunParams{
			ID:                runID,
			OrganizationID:    proj.OrganizationID,
			ProjectID:         proj.ID,
			AgentProfileID:    &agentProfile.ID,
			TriggeredByUserID: in.TriggeredByID,
			ScopeType:         in.ScopeType,
			PackageKey:        pkgKey,
			PromptSnapshot:    prompt,
			BaseBranch:        baseBranch,
			BranchName:        branchName,
			OpenAsDraft:       openAsDraft,
		})
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return ErrRunConflict
			}
			return err
		}

		note := fmt.Sprintf("Queued automated remediation with %s (branch %s)", agentProfile.Name, branchName)
		for _, fid := range findingIDs {
			if err := q.AddRemediationRunFinding(ctx, sqlc.AddRemediationRunFindingParams{
				RunID:     created.ID,
				FindingID: fid,
			}); err != nil {
				return err
			}
			if err := q.CreateFindingEvent(ctx, sqlc.CreateFindingEventParams{
				OrganizationID: proj.OrganizationID,
				FindingID:      fid,
				ActorUserID:    in.TriggeredByID,
				EventType:      "remediation_started",
				Note:           &note,
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return RunDetail{}, err
	}

	s.notify(proj.OrganizationID, proj.ID)

	return s.GetByID(ctx, created.ID)
}

func (s *Service) GetByID(ctx context.Context, runID uuid.UUID) (RunDetail, error) {
	row, err := s.store.Queries.GetRemediationRunDetailByID(ctx, runID)
	if errors.Is(err, pgx.ErrNoRows) {
		return RunDetail{}, ErrRunNotFound
	}
	if err != nil {
		return RunDetail{}, err
	}

	links, err := s.store.Queries.ListRemediationRunFindingIDs(ctx, []uuid.UUID{runID})
	if err != nil {
		return RunDetail{}, err
	}
	fids := make([]uuid.UUID, 0, len(links))
	for _, l := range links {
		fids = append(fids, l.FindingID)
	}

	findingRows, err := s.store.Queries.ListRemediationRunFindings(ctx, runID)
	if err != nil {
		return RunDetail{}, err
	}
	findings := make([]RunFinding, 0, len(findingRows))
	for _, f := range findingRows {
		findings = append(findings, RunFinding{
			ID:             f.ID,
			AdvisoryID:     f.AdvisoryID,
			Title:          f.AdvisoryTitle,
			Severity:       f.Severity,
			InKEV:          f.InKev,
			Status:         f.Status,
			Ecosystem:      f.Ecosystem,
			PackageName:    f.PackageName,
			PackageVersion: f.PackageVersion,
			FixedVersion:   f.FixedVersion,
		})
	}

	return RunDetail{
		Run: sqlc.RemediationRun{
			ID:                row.ID,
			OrganizationID:    row.OrganizationID,
			ProjectID:         row.ProjectID,
			AgentProfileID:    row.AgentProfileID,
			TriggeredByUserID: row.TriggeredByUserID,
			ScopeType:         row.ScopeType,
			PackageKey:        row.PackageKey,
			Status:            row.Status,
			PromptSnapshot:    row.PromptSnapshot,
			BaseBranch:        row.BaseBranch,
			BranchName:        row.BranchName,
			OpenAsDraft:       row.OpenAsDraft,
			WorkspacePath:     row.WorkspacePath,
			CommitSha:         row.CommitSha,
			PrUrl:             row.PrUrl,
			PrNumber:          row.PrNumber,
			Summary:           row.Summary,
			ErrorMessage:      row.ErrorMessage,
			LogTail:           row.LogTail,
			StartedAt:         row.StartedAt,
			FinishedAt:        row.FinishedAt,
			CreatedAt:         row.CreatedAt,
			UpdatedAt:         row.UpdatedAt,
			AgentName:         row.AgentName,
			AgentModel:        row.AgentModel,
			AgentPreset:       row.AgentPreset,
			AgentCliBinary:    row.AgentCliBinary,
			InputTokens:       row.InputTokens,
			OutputTokens:      row.OutputTokens,
			CacheReadTokens:   row.CacheReadTokens,
			CacheWriteTokens:  row.CacheWriteTokens,
			TotalTokens:       row.TotalTokens,
			CostUsd:           row.CostUsd,
			LogTruncated:      row.LogTruncated,
			ReportJson:        row.ReportJson,
		},
		ProjectName:           row.ProjectName,
		ProjectGroupID:        row.ProjectGroupID,
		AgentProfileName:      row.AgentProfileName,
		AgentProfileModel:     row.AgentProfileModel,
		AgentProfilePreset:    row.AgentProfilePreset,
		AgentProfileCLIBinary: row.AgentProfileCliBinary,
		TriggeredByName:       row.TriggeredByName,
		TriggeredByEmail:      row.TriggeredByEmail,
		FindingIDs:            fids,
		Findings:              findings,
	}, nil
}

// Report returns the persisted structured report for the run, or nil if none was recorded.
func (d RunDetail) Report() *RunReport {
	if len(d.Run.ReportJson) == 0 {
		return nil
	}
	var report RunReport
	if err := json.Unmarshal(d.Run.ReportJson, &report); err != nil {
		return nil
	}
	return &report
}

// Agent returns the agent name, model, CLI preset, and binary a run executes with: the snapshot
// taken when a worker claimed it (with the model refined by the CLI stream when available), or the
// current profile for runs still queued or claimed before snapshots existed.
func (d RunDetail) Agent() (name, model *string, preset *sqlc.AgentPreset, binary *string) {
	if d.Run.AgentName != nil {
		p := d.Run.AgentPreset
		if p == nil {
			p = d.AgentProfilePreset
		}
		b := d.Run.AgentCliBinary
		if b == nil {
			b = d.AgentProfileCLIBinary
		}
		return d.Run.AgentName, d.Run.AgentModel, p, b
	}
	return d.AgentProfileName, d.AgentProfileModel, d.AgentProfilePreset, d.AgentProfileCLIBinary
}

// Usage returns the persisted token and CLI-reported USD cost metrics for the run, or nil if none were recorded.
func (d RunDetail) Usage() *RunUsage {
	if d.Run.InputTokens == nil &&
		d.Run.OutputTokens == nil &&
		d.Run.CacheReadTokens == nil &&
		d.Run.CacheWriteTokens == nil &&
		d.Run.TotalTokens == nil &&
		d.Run.CostUsd == nil {
		return nil
	}
	return &RunUsage{
		InputTokens:      d.Run.InputTokens,
		OutputTokens:     d.Run.OutputTokens,
		CacheReadTokens:  d.Run.CacheReadTokens,
		CacheWriteTokens: d.Run.CacheWriteTokens,
		TotalTokens:      d.Run.TotalTokens,
		CostUSD:          d.Run.CostUsd,
	}
}

func (s *Service) Cancel(ctx context.Context, runID uuid.UUID, actorUserID *uuid.UUID) (RunDetail, error) {
	detail, err := s.GetByID(ctx, runID)
	if err != nil {
		return RunDetail{}, err
	}

	reason := "Cancelled by user"
	updated, err := s.store.Queries.CancelRemediationRun(ctx, sqlc.CancelRemediationRunParams{
		ID:           runID,
		ErrorMessage: &reason,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return RunDetail{}, ErrRunNotCancellable
	}
	if err != nil {
		return RunDetail{}, err
	}

	note := fmt.Sprintf("Cancelled automated remediation (branch %s)", updated.BranchName)
	for _, fid := range detail.FindingIDs {
		_ = s.store.Queries.CreateFindingEvent(ctx, sqlc.CreateFindingEventParams{
			OrganizationID: updated.OrganizationID,
			FindingID:      fid,
			ActorUserID:    actorUserID,
			EventType:      "remediation_cancelled",
			Note:           &note,
		})
	}

	s.notify(updated.OrganizationID, updated.ProjectID)
	return s.GetByID(ctx, runID)
}

// ClaimNext atomically claims the oldest queued remediation run and prepares the worker job payload.
func (s *Service) ClaimNext(ctx context.Context) (*ClaimedJob, error) {
	run, err := s.store.Queries.ClaimNextQueuedRemediationRun(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	failRun := func(cause error) error {
		msg := cause.Error()
		now := time.Now().UTC()
		_, _ = s.store.Queries.UpdateRemediationRunProgress(ctx, sqlc.UpdateRemediationRunProgressParams{
			ID:           run.ID,
			Status:       sqlc.RemediationStatusFailed,
			ErrorMessage: &msg,
			FinishedAt:   &now,
		})
		s.notify(run.OrganizationID, run.ProjectID)
		return cause
	}

	row, err := s.store.Queries.GetRemediationRunDetailByID(ctx, run.ID)
	if err != nil {
		return nil, failRun(err)
	}
	proj, err := s.store.Queries.GetProjectByID(ctx, run.ProjectID)
	if err != nil {
		return nil, failRun(err)
	}
	repoURL, ok := pull.ResolveRepoURL(proj.RepoRef)
	if !ok {
		return nil, failRun(ErrMissingRepo)
	}
	owner, repo, ok := ParseGitHubOwnerRepo(repoURL)
	if !ok {
		return nil, failRun(ErrUnsupportedHost)
	}

	if s.secrets == nil || !s.secrets.Configured() {
		return nil, failRun(ErrEncryptionNotReady)
	}
	cred, err := s.resolveWriteCredential(ctx, proj)
	if err != nil {
		return nil, failRun(err)
	}
	gitToken, err := s.writeToken(ctx, cred, repo)
	if err != nil {
		return nil, failRun(err)
	}

	agentProfile, err := s.resolveAgentProfile(ctx, proj.OrganizationID, run.AgentProfileID, proj.DefaultAgentProfileID)
	if err != nil {
		return nil, failRun(err)
	}
	if err := s.store.Queries.SetRemediationRunAgentSnapshot(ctx, sqlc.SetRemediationRunAgentSnapshotParams{
		ID:             run.ID,
		AgentName:      &agentProfile.Name,
		AgentModel:     agentProfile.Model,
		AgentPreset:    &agentProfile.Preset,
		AgentCliBinary: &agentProfile.CliBinary,
	}); err != nil {
		return nil, failRun(err)
	}

	links, err := s.store.Queries.ListRemediationRunFindingIDs(ctx, []uuid.UUID{run.ID})
	if err != nil {
		return nil, failRun(err)
	}
	fids := make([]uuid.UUID, 0, len(links))
	inRun := make(map[uuid.UUID]bool, len(links))
	for _, l := range links {
		fids = append(fids, l.FindingID)
		inRun[l.FindingID] = true
	}

	rows, err := s.store.Queries.ListEnrichedOpenFindingsForRemediation(ctx, sqlc.ListEnrichedOpenFindingsForRemediationParams{
		ProjectID: proj.ID,
	})
	if err != nil {
		return nil, failRun(err)
	}
	findings := make([]ClaimedFinding, 0, len(fids))
	for _, r := range rows {
		if !inRun[r.ID] {
			continue
		}
		findings = append(findings, ClaimedFinding{
			FindingID:    r.ID,
			AdvisoryID:   r.CanonicalID,
			Title:        r.AdvTitle,
			Severity:     r.Severity,
			InKEV:        r.InKev,
			SourceURL:    r.SourceUrl,
			PackageName:  r.PkgName,
			Ecosystem:    r.Ecosystem,
			Version:      r.PkgVersion,
			FixedVersion: r.FixedVersion,
		})
	}

	extraArgs := agentProfile.ExtraArgs
	if extraArgs == nil {
		extraArgs = []string{}
	}
	timeoutSeconds := agentProfile.TimeoutSeconds
	if proj.RemediationTimeoutSeconds != nil {
		timeoutSeconds = *proj.RemediationTimeoutSeconds
	}

	s.notify(run.OrganizationID, run.ProjectID)

	return &ClaimedJob{
		RunID:                run.ID,
		OrganizationID:       run.OrganizationID,
		ProjectID:            run.ProjectID,
		ProjectName:          proj.Name,
		OrgSlug:              SlugifySegment(row.OrgName),
		GroupSlug:            SlugifySegment(row.GroupName),
		ProjectSlug:          SlugifySegment(proj.Name),
		RepoURL:              repoURL,
		RepoOwner:            owner,
		RepoName:             repo,
		GitHubToken:          gitToken.Value,
		GitHubTokenExpiresAt: gitToken.ExpiresAt,
		CommitAuthor:         gitToken.Author,
		ScopeType:            run.ScopeType,
		PackageKey:           run.PackageKey,
		BaseBranch:           run.BaseBranch,
		BranchName:           run.BranchName,
		OpenAsDraft:          run.OpenAsDraft,
		Prompt:               run.PromptSnapshot,
		Agent: ClaimedAgentConfig{
			ID:             agentProfile.ID,
			Name:           agentProfile.Name,
			Preset:         agentProfile.Preset,
			Binary:         agentProfile.CliBinary,
			Model:          agentProfile.Model,
			ExtraArgs:      extraArgs,
			TimeoutSeconds: timeoutSeconds,
		},
		FindingIDs: fids,
		Findings:   findings,
	}, nil
}

type gitWriteToken struct {
	Value     string
	ExpiresAt *time.Time
	Author    *CommitAuthor
}

// writeToken returns a token that can push to and open pull requests on repo. For GitHub App
// credentials it mints an installation token limited to that repository.
func (s *Service) writeToken(ctx context.Context, cred sqlc.GetGitCredentialByIDAndOrgRow, repo string) (gitWriteToken, error) {
	secret, err := s.secrets.Decrypt(cred.TokenEncrypted)
	if err != nil {
		return gitWriteToken{}, errors.New("failed to decrypt GitHub write credential")
	}
	if cred.Kind != sqlc.GitCredentialKindGithubApp {
		return gitWriteToken{Value: secret}, nil
	}
	if s.githubApps == nil || cred.GithubAppID == nil || cred.GithubInstallationID == nil ||
		cred.GithubBotLogin == nil || cred.GithubBotUserID == nil {
		return gitWriteToken{}, errors.New("GitHub App credential is not usable on this server")
	}
	tok, err := s.githubApps.InstallationToken(ctx, githubapp.Credentials{
		AppID:          *cred.GithubAppID,
		InstallationID: *cred.GithubInstallationID,
		PrivateKeyPEM:  secret,
	}, githubapp.TokenOptions{Repository: repo, Permissions: githubapp.WriteContentsAndPullRequests})
	if err != nil {
		return gitWriteToken{}, fmt.Errorf("%w: %v", ErrGitHubAppToken, err)
	}
	bot := githubapp.Bot{Login: *cred.GithubBotLogin, UserID: *cred.GithubBotUserID}
	return gitWriteToken{
		Value:     tok.Value,
		ExpiresAt: &tok.ExpiresAt,
		Author:    &CommitAuthor{Name: bot.Login, Email: bot.CommitEmail()},
	}, nil
}

// RefreshGitHubToken mints a new write token for an active run, so the worker can push after
// an agent run that outlived the token handed out at claim time.
func (s *Service) RefreshGitHubToken(ctx context.Context, runID uuid.UUID) (string, *time.Time, error) {
	row, err := s.store.Queries.GetRemediationRunDetailByID(ctx, runID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, ErrRunNotFound
	}
	if err != nil {
		return "", nil, err
	}
	if isTerminalStatus(row.Status) || row.Status == sqlc.RemediationStatusQueued {
		return "", nil, ErrRunNotActive
	}
	proj, err := s.store.Queries.GetProjectByID(ctx, row.ProjectID)
	if err != nil {
		return "", nil, err
	}
	repoURL, ok := pull.ResolveRepoURL(proj.RepoRef)
	if !ok {
		return "", nil, ErrMissingRepo
	}
	_, repo, ok := ParseGitHubOwnerRepo(repoURL)
	if !ok {
		return "", nil, ErrUnsupportedHost
	}
	if s.secrets == nil || !s.secrets.Configured() {
		return "", nil, ErrEncryptionNotReady
	}
	cred, err := s.resolveWriteCredential(ctx, proj)
	if err != nil {
		return "", nil, err
	}
	tok, err := s.writeToken(ctx, cred, repo)
	if err != nil {
		return "", nil, err
	}
	return tok.Value, tok.ExpiresAt, nil
}

func isTerminalStatus(st sqlc.RemediationStatus) bool {
	switch st {
	case sqlc.RemediationStatusSucceeded,
		sqlc.RemediationStatusNoChanges,
		sqlc.RemediationStatusFailed,
		sqlc.RemediationStatusCancelled:
		return true
	default:
		return false
	}
}

func isValidWorkerStatus(st sqlc.RemediationStatus) bool {
	switch st {
	case sqlc.RemediationStatusCloning,
		sqlc.RemediationStatusRunning,
		sqlc.RemediationStatusVerifying,
		sqlc.RemediationStatusOpeningPr,
		sqlc.RemediationStatusSucceeded,
		sqlc.RemediationStatusNoChanges,
		sqlc.RemediationStatusFailed:
		return true
	default:
		return false
	}
}

// UpdateProgress persists worker status updates, logs, PR links, and finding audit events.
func (s *Service) UpdateProgress(ctx context.Context, runID uuid.UUID, up ProgressUpdate) (RunDetail, error) {
	if !isValidWorkerStatus(up.Status) {
		return RunDetail{}, ErrInvalidStatus
	}

	detail, err := s.GetByID(ctx, runID)
	if err != nil {
		return RunDetail{}, err
	}
	if isTerminalStatus(detail.Run.Status) {
		return detail, nil
	}

	var logTail *string
	if up.LogTail != nil {
		trimmed := *up.LogTail
		if len(trimmed) > maxLogTailBytes {
			trimmed = trimmed[len(trimmed)-maxLogTailBytes:]
		}
		logTail = &trimmed
	}

	var finishedAt *time.Time
	if isTerminalStatus(up.Status) {
		now := time.Now().UTC()
		finishedAt = &now
	}

	var agentModel *string
	if up.AgentModel != nil {
		if trimmed := strings.TrimSpace(*up.AgentModel); trimmed != "" {
			agentModel = &trimmed
		}
	}

	var (
		inputTokens      *int64
		outputTokens     *int64
		cacheReadTokens  *int64
		cacheWriteTokens *int64
		totalTokens      *int64
		costUSD          *float64
	)
	if up.Usage != nil {
		inputTokens = sanitizeTokenCount(up.Usage.InputTokens)
		outputTokens = sanitizeTokenCount(up.Usage.OutputTokens)
		cacheReadTokens = sanitizeTokenCount(up.Usage.CacheReadTokens)
		cacheWriteTokens = sanitizeTokenCount(up.Usage.CacheWriteTokens)
		totalTokens = sanitizeTokenCount(up.Usage.TotalTokens)
		costUSD = sanitizeCostUSD(up.Usage.CostUSD)
	}

	var reportJSON []byte
	if up.Report != nil {
		if encoded, merr := json.Marshal(up.Report); merr == nil && len(encoded) <= maxRunReportBytes {
			reportJSON = encoded
		}
	}

	updated, err := s.store.Queries.UpdateRemediationRunProgress(ctx, sqlc.UpdateRemediationRunProgressParams{
		ID:               runID,
		Status:           up.Status,
		BaseBranch:       strings.TrimSpace(up.BaseBranch),
		BranchName:       strings.TrimSpace(up.BranchName),
		WorkspacePath:    up.WorkspacePath,
		CommitSha:        up.CommitSHA,
		PrUrl:            up.PRURL,
		PrNumber:         up.PRNumber,
		Summary:          up.Summary,
		ErrorMessage:     up.ErrorMessage,
		LogTail:          logTail,
		AgentModel:       agentModel,
		InputTokens:      inputTokens,
		OutputTokens:     outputTokens,
		CacheReadTokens:  cacheReadTokens,
		CacheWriteTokens: cacheWriteTokens,
		TotalTokens:      totalTokens,
		CostUsd:          costUSD,
		ReportJson:       reportJSON,
		FinishedAt:       finishedAt,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return s.GetByID(ctx, runID)
	}
	if err != nil {
		return RunDetail{}, err
	}

	if up.Status == sqlc.RemediationStatusSucceeded {
		note := fmt.Sprintf("Automated remediation finished (branch %s)", updated.BranchName)
		if updated.PrUrl != nil && strings.TrimSpace(*updated.PrUrl) != "" {
			note = fmt.Sprintf("Opened pull request %s", strings.TrimSpace(*updated.PrUrl))
		}
		for _, fid := range detail.FindingIDs {
			_ = s.store.Queries.CreateFindingEvent(ctx, sqlc.CreateFindingEventParams{
				OrganizationID: updated.OrganizationID,
				FindingID:      fid,
				ActorUserID:    updated.TriggeredByUserID,
				EventType:      "remediation_pr_opened",
				Note:           &note,
			})
		}
	} else if up.Status == sqlc.RemediationStatusNoChanges {
		note := "Automated remediation finished without changes"
		if updated.Summary != nil && strings.TrimSpace(*updated.Summary) != "" {
			note += ": " + trimSummary(*updated.Summary, 240)
		}
		for _, fid := range detail.FindingIDs {
			_ = s.store.Queries.CreateFindingEvent(ctx, sqlc.CreateFindingEventParams{
				OrganizationID: updated.OrganizationID,
				FindingID:      fid,
				ActorUserID:    updated.TriggeredByUserID,
				EventType:      "remediation_no_changes",
				Note:           &note,
			})
		}
	} else if up.Status == sqlc.RemediationStatusFailed {
		note := "Automated remediation failed"
		if updated.ErrorMessage != nil && strings.TrimSpace(*updated.ErrorMessage) != "" {
			note = "Automated remediation failed: " + trimSummary(*updated.ErrorMessage, 240)
		}
		for _, fid := range detail.FindingIDs {
			_ = s.store.Queries.CreateFindingEvent(ctx, sqlc.CreateFindingEventParams{
				OrganizationID: updated.OrganizationID,
				FindingID:      fid,
				ActorUserID:    updated.TriggeredByUserID,
				EventType:      "remediation_failed",
				Note:           &note,
			})
		}
	}

	s.notify(updated.OrganizationID, updated.ProjectID)
	return s.GetByID(ctx, runID)
}

type LogChunk struct {
	Seq       int32     `json:"seq"`
	Content   string    `json:"content"`
	CreatedAt time.Time `json:"createdAt"`
}

type RunLogs struct {
	Chunks        []LogChunk `json:"chunks"`
	NextSeq       int32      `json:"nextSeq"`
	LegacyLogTail string     `json:"legacyLogTail,omitempty"`
}

// AppendLogChunk stores an idempotent, ordered chunk of worker output for a remediation run.
func (s *Service) AppendLogChunk(ctx context.Context, runID uuid.UUID, seq int32, content string) error {
	if seq <= 0 {
		return ErrInvalidLogChunk
	}
	if content == "" {
		return nil
	}

	detail, err := s.GetByID(ctx, runID)
	if err != nil {
		return err
	}

	if len(content) > maxLogChunkBytes {
		content = trimUTF8Prefix(content, maxLogChunkBytes)
	}

	totalBytes, err := s.store.Queries.GetRemediationRunLogSize(ctx, runID)
	if err != nil {
		return err
	}
	if totalBytes >= maxRunTotalLogBytes {
		if err := s.store.Queries.MarkRemediationRunLogTruncated(ctx, runID); err != nil {
			return err
		}
		s.notify(detail.Run.OrganizationID, detail.Run.ProjectID)
		return nil
	}
	remaining := int(maxRunTotalLogBytes - totalBytes)
	truncated := false
	if len(content) > remaining {
		content = trimUTF8Prefix(content, remaining)
		truncated = true
	}
	if content == "" {
		if truncated {
			if err := s.store.Queries.MarkRemediationRunLogTruncated(ctx, runID); err != nil {
				return err
			}
			s.notify(detail.Run.OrganizationID, detail.Run.ProjectID)
		}
		return nil
	}

	if err := s.store.Queries.AppendRemediationRunLogChunk(ctx, sqlc.AppendRemediationRunLogChunkParams{
		RunID:   runID,
		Seq:     seq,
		Content: content,
	}); err != nil {
		return err
	}
	if truncated {
		if err := s.store.Queries.MarkRemediationRunLogTruncated(ctx, runID); err != nil {
			return err
		}
	}

	s.notify(detail.Run.OrganizationID, detail.Run.ProjectID)
	return nil
}

func sanitizeTokenCount(v *int64) *int64 {
	if v == nil || *v < 0 {
		return nil
	}
	val := *v
	return &val
}

func sanitizeCostUSD(v *float64) *float64 {
	if v == nil || math.IsNaN(*v) || math.IsInf(*v, 0) || *v < 0 {
		return nil
	}
	val := *v
	return &val
}

// GetLogs returns all log chunks strictly after afterSeq, falling back to the legacy 64 KB
// log_tail column on initial reads (afterSeq == 0) for historical runs without chunks.
func (s *Service) GetLogs(ctx context.Context, runID uuid.UUID, afterSeq int32) (RunLogs, error) {
	if afterSeq < 0 {
		afterSeq = 0
	}
	detail, err := s.GetByID(ctx, runID)
	if err != nil {
		return RunLogs{}, err
	}

	rows, err := s.store.Queries.ListRemediationRunLogChunks(ctx, sqlc.ListRemediationRunLogChunksParams{
		RunID: runID,
		Seq:   afterSeq,
	})
	if err != nil {
		return RunLogs{}, err
	}

	chunks := make([]LogChunk, 0, len(rows))
	nextSeq := afterSeq
	for _, row := range rows {
		chunks = append(chunks, LogChunk{
			Seq:       row.Seq,
			Content:   row.Content,
			CreatedAt: row.CreatedAt,
		})
		if row.Seq > nextSeq {
			nextSeq = row.Seq
		}
	}

	out := RunLogs{
		Chunks:  chunks,
		NextSeq: nextSeq,
	}
	if afterSeq == 0 && len(chunks) == 0 && detail.Run.LogTail != nil && *detail.Run.LogTail != "" {
		out.LegacyLogTail = *detail.Run.LogTail
	}
	return out, nil
}

func trimUTF8Prefix(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && (s[end]&0xc0) == 0x80 {
		end--
	}
	return s[:end]
}
