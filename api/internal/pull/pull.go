package pull

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sync/errgroup"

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
	githubToken string
}

func NewService(st *store.Store, ing *ingest.Service, githubToken string) *Service {
	return &Service{store: st, ingest: ing, githubToken: githubToken}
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

func (s *Service) resolveHeadSHA(ctx context.Context, repoURL string) (string, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	cmd := exec.CommandContext(cmdCtx, "git", "ls-remote", repoURL, "HEAD")
	env := append(filteredEnvWithout("GITHUB_TOKEN"), "GIT_TERMINAL_PROMPT=0")
	if tok := githubTokenForURL(repoURL, s.githubToken); tok != "" {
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
		return "", fmt.Errorf("%s", msg)
	}
	line := strings.TrimSpace(stdout.String())
	if sha, _, ok := strings.Cut(line, "\t"); ok && strings.TrimSpace(sha) != "" {
		return strings.TrimSpace(sha), nil
	}
	return "unknown", nil
}

func (s *Service) generateInventory(ctx context.Context, repoURL string) (sbom.TrivyReport, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	cmd := exec.CommandContext(
		cmdCtx,
		"trivy",
		"repo", "--quiet", "--scanners", "", "--include-dev-deps", "--list-all-pkgs", "--format", "json", repoURL,
	)
	env := filteredEnvWithout("GITHUB_TOKEN")
	if tok := githubTokenForURL(repoURL, s.githubToken); tok != "" {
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
		return sbom.TrivyReport{}, fmt.Errorf("%s", msg)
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

	var (
		commitSHA string
		report    sbom.TrivyReport
	)
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		sha, err := s.resolveHeadSHA(gctx, repoURL)
		if err != nil {
			return err
		}
		commitSHA = sha
		return nil
	})
	g.Go(func() error {
		rep, err := s.generateInventory(gctx, repoURL)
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
