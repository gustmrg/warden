// Command warden-scan runs Gitleaks or TruffleHog in CI and sends Warden only
// metadata and HMAC fingerprints of the secrets it finds.
//
// Configuration comes from the environment so secrets never appear in the
// process list: WARDEN_URL, WARDEN_TOKEN (project ingest token) and
// WARDEN_FINGERPRINT_KEY (organization key). Arguments after "--" are passed
// to the scanner.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"time"

	"warden/api/internal/secretscan"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "warden-scan:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("warden-scan", flag.ContinueOnError)
	repo := fs.String("repo", ".", "repositório a varrer")
	scanner := fs.String("scanner", envOr("WARDEN_SCANNER", secretscan.ScannerGitleaks), "gitleaks ou trufflehog")
	full := fs.Bool("full", os.Getenv("WARDEN_SCAN_FULL") == "true", "varrer todo o histórico (onboarding)")
	dryRun := fs.Bool("dry-run", false, "imprimir o relatório sanitizado em vez de enviá-lo")
	if err := fs.Parse(args); err != nil {
		return err
	}

	keyVersion, key, err := secretscan.ParseKey(os.Getenv("WARDEN_FINGERPRINT_KEY"))
	if err != nil {
		return fmt.Errorf("WARDEN_FINGERPRINT_KEY: %w", err)
	}
	baseURL := strings.TrimRight(os.Getenv("WARDEN_URL"), "/")
	token := os.Getenv("WARDEN_TOKEN")
	if !*dryRun && (baseURL == "" || token == "") {
		return errors.New("WARDEN_URL e WARDEN_TOKEN são obrigatórios (em PRs de fork os secrets do CI não ficam disponíveis)")
	}

	r := detectRange(ciEnv{getenv: os.Getenv, readFile: os.ReadFile, git: gitCLI{dir: *repo}}, *full)
	switch {
	case r.base == "":
		fmt.Fprintf(os.Stderr, "warden-scan: %s no %s\n", *scanner, r.reason)
	case r.reason != "":
		fmt.Fprintf(os.Stderr, "warden-scan: %s em %s..%s (%s)\n", *scanner, short(r.base), short(r.head), r.reason)
	default:
		fmt.Fprintf(os.Stderr, "warden-scan: %s em %s..%s\n", *scanner, short(r.base), short(r.head))
	}

	leaks, err := runScanner(ctx, *scanner, *repo, r, fs.Args())
	if err != nil {
		return err
	}
	commit := r.head
	if commit == "HEAD" {
		commit = ""
	}
	report := secretscan.BuildReport(*scanner, keyVersion, key, r.branch, commit, leaks)
	if err := report.Validate(); err != nil {
		return fmt.Errorf("relatório inválido: %w", err)
	}

	if *dryRun {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}

	result, err := send(ctx, baseURL+"/api/v1/ingest/secrets", token, report)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "warden-scan: %d achados enviados (%d novos, %d já conhecidos, %d ignorados por exceção)\n",
		result.Received, result.Created, result.Updated, result.Ignored)
	return nil
}

type ingestResult struct {
	Received int `json:"received"`
	Created  int `json:"created"`
	Updated  int `json:"updated"`
	Ignored  int `json:"ignored"`
}

func send(ctx context.Context, url, token string, report secretscan.Report) (ingestResult, error) {
	body, err := json.Marshal(report)
	if err != nil {
		return ingestResult{}, err
	}
	client := &http.Client{Timeout: 60 * time.Second}

	var lastErr error
	for attempt := range 3 {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ingestResult{}, ctx.Err()
			case <-time.After(time.Duration(attempt*attempt) * 2 * time.Second):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return ingestResult{}, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "warden-scan")

		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()

		if resp.StatusCode == http.StatusOK {
			var result ingestResult
			if err := json.Unmarshal(raw, &result); err != nil {
				return ingestResult{}, fmt.Errorf("resposta inesperada do Warden: %w", err)
			}
			return result, nil
		}
		var apiErr struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &apiErr)
		lastErr = fmt.Errorf("Warden respondeu %d: %s", resp.StatusCode, apiErr.Error)
		if resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
			return ingestResult{}, lastErr
		}
	}
	return ingestResult{}, lastErr
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func short(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}
