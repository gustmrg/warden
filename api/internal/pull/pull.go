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
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/sync/errgroup"

	"warden/api/internal/crypto"
	"warden/api/internal/ingest"
	"warden/api/internal/sbom"
	"warden/api/internal/store"
	"warden/api/internal/store/sqlc"
)

type CollectResult struct {
	OK        bool
	ProjectID uuid.UUID
	CommitSHA string
	Result    ingest.StoreResult
	Error     string
}

type Service struct {
	store       *store.Store
	ingest      *ingest.Service
	secrets     *crypto.SecretBox
	githubToken string
}

func NewService(st *store.Store, ing *ingest.Service, secrets *crypto.SecretBox, githubToken string) *Service {
	return &Service{
		store:       st,
		ingest:      ing,
		secrets:     secrets,
		githubToken: githubToken,
	}
}

func (s *Service) HasDefaultToken() bool {
	return s.githubToken != ""
}

func (s *Service) resolveToken(ctx context.Context, proj sqlc.Project) (string, error) {
	if proj.GitCredentialID == nil {
		return s.githubToken, nil
	}
	cred, err := s.store.Queries.GetGitCredentialByID(ctx, *proj.GitCredentialID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", errors.New("Configured Git credential not found")
	}
	if err != nil {
		return "", fmt.Errorf("failed to load Git credential: %w", err)
	}
	if s.secrets == nil || !s.secrets.Configured() {
		return "", errors.New("ENCRYPTION_KEY is not configured; cannot decrypt Git credential")
	}
	tok, err := s.secrets.Decrypt(cred.TokenEncrypted)
	if err != nil {
		return "", errors.New("failed to decrypt Git credential")
	}
	return tok, nil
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
	return "unknown", nil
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

	// Decodificação em streaming direto do pipe do Trivy (sem maxBuffer em memória).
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
		return sbom.TrivyReport{}, fmt.Errorf("Relatório JSON do Trivy inválido: %w", decErr)
	}
	return report, nil
}

func (s *Service) CollectProject(ctx context.Context, proj sqlc.Project) CollectResult {
	repoURL, ok := ResolveRepoURL(proj.RepoRef)
	if !ok {
		return CollectResult{
			OK:        false,
			ProjectID: proj.ID,
			Error:     "Repositório não configurado ou inválido",
		}
	}

	token, err := s.resolveToken(ctx, proj)
	if err != nil {
		return CollectResult{
			OK:        false,
			ProjectID: proj.ID,
			Error:     err.Error(),
		}
	}

	var (
		commitSHA string
		report    sbom.TrivyReport
	)
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		sha, err := s.resolveHeadSHA(gctx, repoURL, token)
		if err != nil {
			return err
		}
		commitSHA = sha
		return nil
	})
	g.Go(func() error {
		rep, err := s.generateInventory(gctx, repoURL, token)
		if err != nil {
			return err
		}
		report = rep
		return nil
	})
	if err := g.Wait(); err != nil {
		msg := err.Error()
		if len(msg) > 500 {
			msg = msg[:500]
		}
		return CollectResult{OK: false, ProjectID: proj.ID, Error: msg}
	}

	components := sbom.ParseTrivyReport(report)
	res, err := s.ingest.StoreInventory(ctx, proj.ID, proj.OrganizationID, components, commitSHA, sbom.FormatTrivyJSON)
	if err != nil {
		msg := err.Error()
		if len(msg) > 500 {
			msg = msg[:500]
		}
		return CollectResult{OK: false, ProjectID: proj.ID, Error: msg}
	}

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
		results = append(results, s.CollectProject(ctx, p))
	}
	return results, nil
}
