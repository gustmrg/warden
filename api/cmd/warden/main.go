package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/joho/godotenv"

	"warden/api/internal/alerts"
	"warden/api/internal/auth"
	"warden/api/internal/config"
	"warden/api/internal/crypto"
	"warden/api/internal/evaluator"
	"warden/api/internal/githubapp"
	"warden/api/internal/httpapi"
	"warden/api/internal/ingest"
	"warden/api/internal/posture"
	"warden/api/internal/pull"
	"warden/api/internal/remediation"
	"warden/api/internal/safenet"
	"warden/api/internal/scheduler"
	"warden/api/internal/secscan"
	"warden/api/internal/sources"
	"warden/api/internal/store"
	"warden/api/internal/worker"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if len(os.Args) > 1 && os.Args[1] == "worker" {
		if err := runWorker(logger, os.Args[2:]); err != nil {
			logger.Error("warden worker exited with error", "error", err)
			os.Exit(1)
		}
		return
	}
	if err := run(logger); err != nil {
		logger.Error("warden exited with error", "error", err)
		os.Exit(1)
	}
}

func runWorker(logger *slog.Logger, args []string) error {
	_ = godotenv.Load()

	defaultWS, _ := worker.DefaultWorkspaceDir()
	if envWS := strings.TrimSpace(os.Getenv("WARDEN_WORKSPACE_DIR")); envWS != "" {
		defaultWS = envWS
	}
	defaultAPIURL := strings.TrimSpace(os.Getenv("WARDEN_API_URL"))
	if defaultAPIURL == "" {
		defaultAPIURL = "http://127.0.0.1:3001"
	}
	defaultToken := strings.TrimSpace(os.Getenv("WARDEN_WORKER_TOKEN"))

	fs := flag.NewFlagSet("worker", flag.ContinueOnError)
	apiURL := fs.String("api-url", defaultAPIURL, "Warden API base URL (env: WARDEN_API_URL)")
	token := fs.String("token", defaultToken, "Worker token or admin write API token (env: WARDEN_WORKER_TOKEN)")
	workspaceDir := fs.String("workspace-dir", defaultWS, "Root directory for bare repo cache, worktrees, and logs (env: WARDEN_WORKSPACE_DIR)")
	pollInterval := fs.Duration("poll-interval", 5*time.Second, "Polling interval when queue is empty")
	keepFailed := fs.Bool("keep-failed-workspaces", false, "Retain worktree directory when a remediation run fails")
	verifyTrivy := fs.Bool("verify-trivy", true, "Run trivy fs after agent edits when trivy is installed")
	enableZAP := fs.Bool("enable-zap-scans", true, "Claim and run queued OWASP ZAP Baseline/API scans using Docker")
	zapImage := fs.String("zap-image", worker.DefaultZAPImage, "Docker image used for OWASP ZAP Baseline and API scans")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	if strings.TrimSpace(*token) == "" {
		return errors.New("missing worker token: set --token or WARDEN_WORKER_TOKEN")
	}
	if strings.TrimSpace(*workspaceDir) == "" {
		return errors.New("missing workspace directory: set --workspace-dir or WARDEN_WORKSPACE_DIR")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	httpClient := &http.Client{Timeout: 30 * time.Second}
	apiClient := worker.NewHTTPClient(*apiURL, *token, httpClient)
	var scanRunner *worker.ScanRunner
	if *enableZAP {
		scanRunner = &worker.ScanRunner{
			Client:   apiClient,
			Executor: &worker.DockerZAPExecutor{Image: *zapImage},
			Logger:   logger,
		}
	}
	runner := &worker.Runner{
		Client:               apiClient,
		Git:                  &worker.ExecGitOps{},
		CLI:                  &worker.ExecCLIRunner{},
		PRs:                  worker.NewGitHubPRCreator(httpClient),
		WorkspaceDir:         *workspaceDir,
		PollInterval:         *pollInterval,
		KeepFailedWorkspaces: *keepFailed,
		VerifyWithTrivy:      *verifyTrivy,
		Scans:                scanRunner,
		Logger:               logger,
	}
	return runner.Run(ctx)
}

func run(logger *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer st.Close()

	if err := store.Migrate(ctx, st.Pool); err != nil {
		return err
	}
	logger.Info("Migrations applied")

	// `warden migrate` runs the migrations and exits.
	if len(os.Args) > 1 && os.Args[1] == "migrate" {
		return nil
	}

	httpClient := &http.Client{Timeout: 30 * time.Second}
	secrets := crypto.NewSecretBox(cfg.EncryptionKey)
	alertSvc := alerts.NewService(st, secrets, cfg.PublicWebURL, alerts.NewDiscordProvider(httpClient), logger)
	evalSvc := evaluator.NewService(
		st,
		sources.NewOSVClient(httpClient),
		sources.NewKEVClient(httpClient),
		sources.NewEPSSClient(httpClient),
		sources.NewNVDClient(httpClient, cfg.NVDAPIKey),
		alertSvc,
	)
	ingestSvc := ingest.NewService(st, evalSvc)
	githubApps := githubapp.NewClient(httpClient)
	pullSvc := pull.NewService(st, ingestSvc, secrets, githubApps, cfg.GitHubToken)
	remediationSvc := remediation.NewService(st, secrets, githubApps)

	authSvc := auth.NewService(st, auth.Options{
		GoogleClientID:      cfg.GoogleClientID,
		GoogleClientSecret:  cfg.GoogleClientSecret,
		CallbackURL:         cfg.AuthCallbackURL,
		PublicWebURL:        cfg.PublicWebURL,
		BootstrapAdminEmail: cfg.BootstrapAdminEmail,
		AllowedDomains:      cfg.AuthAllowedDomains,
		SessionTTL:          time.Duration(cfg.SessionTTLHours) * time.Hour,
		DevLogin:            cfg.AuthDevLogin,
	})
	if cfg.AuthDevLogin {
		logger.Warn("AUTH_DEV_LOGIN is enabled: anyone who can reach this server can sign in by typing an email. Use it only for local development or evaluation.")
	}

	secscanSvc := secscan.NewService(st)
	postureSvc := posture.NewService(st, secscanSvc, secrets, cfg.SecurityScanAllowPrivateTargets, logger)

	apiServer := httpapi.NewServer(st, secrets, authSvc, ingestSvc, evalSvc, pullSvc, alertSvc, remediationSvc, githubApps, cfg.WorkerToken, cfg.WebDistDir, logger)
	apiServer.SetPostureService(postureSvc)

	allowlist, err := safenet.ParseHostAllowlist(cfg.IntegrationAllowedHosts)
	if err != nil {
		logger.Error("invalid INTEGRATION_ALLOWED_HOSTS", "error", err)
		os.Exit(1)
	}
	var integrationTLS *tls.Config
	if cfg.IntegrationCACertFile != "" {
		rootCAs, err := safenet.LoadRootCAs(cfg.IntegrationCACertFile)
		if err != nil {
			logger.Error("failed to load INTEGRATION_CA_CERT_FILE", "error", err)
			os.Exit(1)
		}
		integrationTLS = &tls.Config{RootCAs: rootCAs, MinVersion: tls.VersionTLS12}
	}
	apiServer.SetIntegrationNetOptions(safenet.TransportOptions{
		AllowedHosts: allowlist,
		TLSConfig:    integrationTLS,
	}, cfg.IntegrationAllowedHosts)

	schedulerDone := make(chan struct{})
	if cfg.ScanIntervalHours > 0 {
		sched := scheduler.New(
			pullSvc,
			evalSvc,
			func() { apiServer.NotifyUpdate(uuid.Nil, "sync_completed", nil) },
			time.Duration(cfg.ScanIntervalHours*float64(time.Hour)),
			logger,
		)
		sched.SetPostureScanner(postureSvc)
		go func() {
			defer close(schedulerDone)
			sched.Run(ctx)
		}()
	} else {
		close(schedulerDone)
	}

	alertWorkerDone := alertSvc.StartWorker(ctx)
	addr := fmt.Sprintf("%s:%d", cfg.Host, cfg.Port)
	srv := &http.Server{
		Addr:              addr,
		Handler:           apiServer.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("Warden API listening", "addr", addr, "version", httpapi.Version)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		stop()
		<-alertWorkerDone
		<-schedulerDone
		return err
	case <-ctx.Done():
		logger.Info("Encerrando Warden...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		<-alertWorkerDone
		<-schedulerDone
		return nil
	}
}
