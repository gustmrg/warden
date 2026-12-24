package pull

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"warden/api/internal/crypto"
	"warden/api/internal/githubapp"
	"warden/api/internal/ingest"
	"warden/api/internal/sbom"
	"warden/api/internal/store"
	"warden/api/internal/store/sqlc"
)

// unknownSHA stands for a HEAD that git could not report, for example in an empty repository.
const unknownSHA = "unknown"

type CollectResult struct {
	OK        bool
	ProjectID uuid.UUID
	CommitSHA string
	Result    ingest.StoreResult
	Error     string
}

type scan struct {
	repoURL    string
	commitSHA  string
	snapshotID uuid.UUID
}

type Service struct {
	store       *store.Store
	ingest      *ingest.Service
	secrets     *crypto.SecretBox
	githubApps  *githubapp.Client
	githubToken string

	// Kept in memory on purpose: a restart, and so a Trivy upgrade, scans every repository again.
	lastScansMu sync.Mutex
	lastScans   map[uuid.UUID]scan

	// Optional test hooks to stub external git/trivy binaries.
	HeadResolver       func(ctx context.Context, repoURL, token string) (string, error)
	InventoryGenerator func(ctx context.Context, repoURL, token string) (sbom.TrivyReport, error)
}

func NewService(st *store.Store, ing *ingest.Service, secrets *crypto.SecretBox, githubApps *githubapp.Client, githubToken string) *Service {
	return &Service{
		store:       st,
		ingest:      ing,
		secrets:     secrets,
		githubApps:  githubApps,
		githubToken: githubToken,
		lastScans:   make(map[uuid.UUID]scan),
	}
}

func (s *Service) HasDefaultToken() bool {
	return s.githubToken != ""
}

func (s *Service) resolveToken(ctx context.Context, proj sqlc.Project, repoURL string) (string, error) {
	return s.resolveTokenByID(ctx, proj.GitCredentialID, repoURL)
}

func (s *Service) resolveTokenByID(ctx context.Context, gitCredentialID *uuid.UUID, repoURL string) (string, error) {
	if gitCredentialID == nil {
		return s.githubToken, nil
	}
	if s.store == nil {
		return "", errors.New("Configured Git credential not found")
	}
	cred, err := s.store.Queries.GetGitCredentialByID(ctx, *gitCredentialID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", errors.New("Configured Git credential not found")
	}
	if err != nil {
		return "", fmt.Errorf("failed to load Git credential: %w", err)
	}
	if s.secrets == nil || !s.secrets.Configured() {
		return "", errors.New("ENCRYPTION_KEY is not configured; cannot decrypt Git credential")
	}
	secret, err := s.secrets.Decrypt(cred.TokenEncrypted)
	if err != nil {
		return "", errors.New("failed to decrypt Git credential")
	}
	if cred.Kind != sqlc.GitCredentialKindGithubApp {
		return secret, nil
	}

	// Installation tokens only work on github.com, so other hosts are cloned without one.
	repoName, ok := githubRepoName(repoURL)
	if !ok {
		return "", nil
	}
	if s.githubApps == nil || cred.GithubAppID == nil || cred.GithubInstallationID == nil {
		return "", errors.New("GitHub App credential is not usable on this server")
	}
	tok, err := s.githubApps.InstallationToken(ctx, githubapp.Credentials{
		AppID:          *cred.GithubAppID,
		InstallationID: *cred.GithubInstallationID,
		PrivateKeyPEM:  secret,
	}, githubapp.TokenOptions{Repository: repoName, Permissions: githubapp.ReadContents})
	if err != nil {
		return "", fmt.Errorf("failed to create GitHub App installation token: %w", err)
	}
	return tok.Value, nil
}

func (s *Service) headSHA(ctx context.Context, repoURL, token string) (string, error) {
	if s.HeadResolver != nil {
		return s.HeadResolver(ctx, repoURL, token)
	}
	return s.resolveHeadSHA(ctx, repoURL, token)
}

func (s *Service) inventory(ctx context.Context, repoURL, token string) (sbom.TrivyReport, error) {
	if s.InventoryGenerator != nil {
		return s.InventoryGenerator(ctx, repoURL, token)
	}
	return s.generateInventory(ctx, repoURL, token)
}

func formatPullError(raw string, hasToken bool) string {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	isAuthOrMissing := strings.Contains(lower, "could not read username") ||
		strings.Contains(lower, "terminal prompts disabled") ||
		strings.Contains(lower, "authentication failed") ||
		strings.Contains(lower, "invalid username or token") ||
		strings.Contains(lower, "invalid username or password") ||
		strings.Contains(lower, "repository not found") ||
		strings.Contains(lower, "the requested url returned error: 403") ||
		strings.Contains(lower, "the requested url returned error: 401")

	if isAuthOrMissing {
		if hasToken {
			return "Repository could not be accessed with the configured Git credential. Check the repository URL and token permissions."
		}
		return "Repository requires authentication or was not found. Attach a GitHub credential in Settings or verify the repository URL."
	}
	if len(trimmed) > 500 {
		return trimmed[:500]
	}
	return trimmed
}

// CheckRepoAccess verifies that Warden can reach the repository HEAD with the
// configured credential (or without one for public repos) before saving pull settings.
func (s *Service) CheckRepoAccess(ctx context.Context, repoRef *string, gitCredentialID *uuid.UUID) error {
	repoURL, ok := ResolveRepoURL(repoRef)
	if !ok {
		return errors.New("Pull mode requires a repository as owner/repo (GitHub) or an https URL")
	}
	token, err := s.resolveTokenByID(ctx, gitCredentialID, repoURL)
	if err != nil {
		return err
	}
	checkCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	if _, err := s.headSHA(checkCtx, repoURL, token); err != nil {
		return errors.New(formatPullError(err.Error(), githubTokenForURL(repoURL, token) != ""))
	}
	return nil
}

func (s *Service) recordPullResult(ctx context.Context, projectID uuid.UUID, errMsg *string) {
	if s.store == nil {
		return
	}
	now := time.Now().UTC()
	_ = s.store.Queries.RecordProjectPullResult(ctx, sqlc.RecordProjectPullResultParams{
		ID:                projectID,
		LastPullError:     errMsg,
		LastPullAttemptAt: &now,
	})
}

// sanitizeToken strips the raw token and its Basic Auth base64 encoding from command error messages.
func sanitizeToken(msg, token string) string {
	if token == "" || msg == "" {
		return msg
	}
	out := strings.ReplaceAll(msg, token, "[REDACTED]")
	basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
	return strings.ReplaceAll(out, basic, "[REDACTED]")
}

func filteredEnvWithout(key string) []string {
	prefix := key + "="
	env := os.Environ()
	out := make([]string, 0, len(env))
	for _, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func (s *Service) resolveHeadSHA(ctx context.Context, repoURL, token string) (string, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	cmd := exec.CommandContext(cmdCtx, "git", "ls-remote", repoURL, "HEAD")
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
	cmd.Env = env

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("%s", sanitizeToken(msg, tok))
	}
	line := strings.TrimSpace(stdout.String())
	if sha, _, ok := strings.Cut(line, "\t"); ok && strings.TrimSpace(sha) != "" {
		return strings.TrimSpace(sha), nil
	}
	return unknownSHA, nil
}

func (s *Service) generateInventory(ctx context.Context, repoURL, token string) (sbom.TrivyReport, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	cmd := exec.CommandContext(
		cmdCtx,
		"trivy",
		"repo", "--quiet", "--scanners", "", "--include-dev-deps", "--list-all-pkgs", "--format", "json", repoURL,
	)
	env := filteredEnvWithout("GITHUB_TOKEN")
	tok := githubTokenForURL(repoURL, token)
	if tok != "" {
		env = append(env, "GITHUB_TOKEN="+tok)
	}
	cmd.Env = env

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return sbom.TrivyReport{}, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		return sbom.TrivyReport{}, err
	}

	// Stream-decode straight from Trivy's pipe (no in-memory maxBuffer).
	var report sbom.TrivyReport
	decErr := json.NewDecoder(stdout).Decode(&report)
	waitErr := cmd.Wait()
	if waitErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = waitErr.Error()
		}
		return sbom.TrivyReport{}, fmt.Errorf("%s", sanitizeToken(msg, tok))
	}
	if decErr != nil {
		return sbom.TrivyReport{}, fmt.Errorf("invalid Trivy JSON report: %w", decErr)
	}
	return report, nil
}

// unchangedSince reports the snapshot from the last scan when the repository is still at the
// same commit and no other inventory (such as a push ingest) has replaced that snapshot.
func (s *Service) unchangedSince(ctx context.Context, projectID uuid.UUID, repoURL, commitSHA string) (uuid.UUID, bool) {
	s.lastScansMu.Lock()
	last, ok := s.lastScans[projectID]
	s.lastScansMu.Unlock()
	if !ok || last.repoURL != repoURL || last.commitSHA != commitSHA || commitSHA == unknownSHA {
		return uuid.Nil, false
	}
	latest, err := s.store.Queries.GetLatestSnapshotByProject(ctx, projectID)
	if err != nil || latest.ID != last.snapshotID {
		return uuid.Nil, false
	}
	return latest.ID, true
}

// CollectProject always scans the repository, even when its HEAD has not moved.
func (s *Service) CollectProject(ctx context.Context, proj sqlc.Project) CollectResult {
	return s.collectProject(ctx, proj, false)
}

func (s *Service) collectProject(ctx context.Context, proj sqlc.Project, skipUnchanged bool) CollectResult {
	fail := func(msg string) CollectResult {
		if len(msg) > 500 {
			msg = msg[:500]
		}
		s.recordPullResult(ctx, proj.ID, &msg)
		return CollectResult{OK: false, ProjectID: proj.ID, Error: msg}
	}

	repoURL, ok := ResolveRepoURL(proj.RepoRef)
	if !ok {
		return fail("Repository not configured or invalid")
	}

	token, err := s.resolveToken(ctx, proj, repoURL)
	if err != nil {
		return fail(err.Error())
	}

	// HEAD is resolved before the scan so a push in between makes the next cycle scan again.
	commitSHA, err := s.headSHA(ctx, repoURL, token)
	if err != nil {
		return fail(formatPullError(err.Error(), githubTokenForURL(repoURL, token) != ""))
	}
	if skipUnchanged {
		if snapshotID, ok := s.unchangedSince(ctx, proj.ID, repoURL, commitSHA); ok {
			s.recordPullResult(ctx, proj.ID, nil)
			return CollectResult{
				OK:        true,
				ProjectID: proj.ID,
				CommitSHA: commitSHA,
				Result:    ingest.StoreResult{Deduplicated: true, SnapshotID: snapshotID, ProjectID: &proj.ID},
			}
		}
	}

	report, err := s.inventory(ctx, repoURL, token)
	if err != nil {
		return fail(formatPullError(err.Error(), githubTokenForURL(repoURL, token) != ""))
	}

	components := sbom.ParseTrivyReport(report)
	res, err := s.ingest.StoreInventory(ctx, proj.ID, proj.OrganizationID, components, commitSHA, sbom.FormatTrivyJSON)
	if err != nil {
		return fail(err.Error())
	}

	s.lastScansMu.Lock()
	s.lastScans[proj.ID] = scan{repoURL: repoURL, commitSHA: commitSHA, snapshotID: res.SnapshotID}
	s.lastScansMu.Unlock()

	s.recordPullResult(ctx, proj.ID, nil)
	return CollectResult{
		OK:        true,
		ProjectID: proj.ID,
		CommitSHA: commitSHA,
		Result:    res,
	}
}

func (s *Service) CollectPullProjects(ctx context.Context) ([]CollectResult, error) {
	projects, err := s.store.Queries.ListPullProjects(ctx)
	if err != nil {
		return nil, err
	}
	results := make([]CollectResult, 0, len(projects))
	for _, p := range projects {
		if ctx.Err() != nil {
			return results, ctx.Err()
		}
		results = append(results, s.collectProject(ctx, p, true))
	}
	return results, nil
}
