package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/google/uuid"

	"warden/api/internal/alerts"
	"warden/api/internal/auth"
	"warden/api/internal/config"
	"warden/api/internal/crypto"
	"warden/api/internal/evaluator"
	"warden/api/internal/httpapi"
	"warden/api/internal/ingest"
	"warden/api/internal/pull"
	"warden/api/internal/sources"
	"warden/api/internal/store"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(logger); err != nil {
		logger.Error("warden encerrado com erro", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("configuração inválida: %w", err)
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
	logger.Info("Migrações aplicadas")

	// Suporta subcomando `warden migrate` para rodar só as migrações e sair.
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
	ingestSvc := ingest.NewService(st, evalSvc, alertSvc)
	pullSvc := pull.NewService(st, ingestSvc, secrets, cfg.GitHubToken)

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

	apiServer := httpapi.NewServer(st, secrets, authSvc, ingestSvc, evalSvc, pullSvc, alertSvc, cfg.WebDistDir, logger)

	// Scheduler periódico (coleta pull + reavaliação de todos os projetos)
	schedulerDone := make(chan struct{})
	if cfg.ScanIntervalHours > 0 {
		interval := time.Duration(cfg.ScanIntervalHours * float64(time.Hour))
		go func() {
			defer close(schedulerDone)
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					logger.Info("Executando coleta pull e reavaliação agendada de vulnerabilidades...")
					collected, err := pullSvc.CollectPullProjects(ctx)
					if err != nil {
						if ctx.Err() == nil {
							logger.Error("Erro na coleta pull agendada", "error", err)
						}
						continue
					}
					evaluated := make(map[uuid.UUID]struct{})
					for _, c := range collected {
						if !c.OK {
							logger.Warn("Falha na coleta pull", "projectId", c.ProjectID, "error", c.Error)
							continue
						}
						if !c.Result.Deduplicated {
							evaluated[c.ProjectID] = struct{}{}
						}
					}
					if _, err := evalSvc.EvaluateAllProjects(ctx, evaluated); err != nil && ctx.Err() == nil {
						logger.Error("Erro na reavaliação agendada", "error", err)
						continue
					}
					apiServer.NotifyUpdate(uuid.Nil, "sync_completed", nil)
				}
			}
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
		logger.Info("Warden API escutando", "addr", addr)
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
