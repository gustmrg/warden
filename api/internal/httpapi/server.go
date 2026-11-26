package httpapi

import (
	"log/slog"
	"net/http"

	"warden/api/internal/alerts"
	"warden/api/internal/auth"
	"warden/api/internal/crypto"
	"warden/api/internal/evaluator"
	"warden/api/internal/ingest"
	"warden/api/internal/pull"
	"warden/api/internal/store"
)

type Server struct {
	store      *store.Store
	secrets    *crypto.SecretBox
	auth       *auth.Service
	ingest     *ingest.Service
	evaluator  *evaluator.Service
	pull       *pull.Service
	alerts     *alerts.Service
	events     *eventBroker
	webDistDir string
	logger     *slog.Logger
}

func NewServer(
	st *store.Store,
	secrets *crypto.SecretBox,
	authSvc *auth.Service,
	ing *ingest.Service,
	eval *evaluator.Service,
	pullSvc *pull.Service,
	alertSvc *alerts.Service,
	webDistDir string,
	logger *slog.Logger,
) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{
		store:      st,
		secrets:    secrets,
		auth:       authSvc,
		ingest:     ing,
		evaluator:  eval,
		pull:       pullSvc,
		alerts:     alertSvc,
		events:     newEventBroker(),
		webDistDir: webDistDir,
		logger:     logger,
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Público
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("GET /api/v1/auth/providers", s.handleAuthProviders)
	mux.HandleFunc("GET /api/v1/auth/google/start", s.handleGoogleStart)
	mux.HandleFunc("GET /api/v1/auth/google/callback", s.handleGoogleCallback)
	mux.HandleFunc("POST /api/v1/auth/logout", s.handleAuthLogout)
	mux.HandleFunc("POST /api/v1/auth/dev/login", s.handleDevLogin)

	// Ingest CI (autenticado via ingest_token de projeto)
	mux.HandleFunc("POST /api/v1/ingest", s.handleIngest)
	mux.HandleFunc("POST /api/v1/ingest/secrets", s.handleIngestSecrets)

	// Sessão / Tokens pessoais
	mux.HandleFunc("GET /api/v1/auth/me", s.requireAuth(s.handleAuthMe))
	mux.HandleFunc("GET /api/v1/me/tokens", s.requireAuth(s.handleListMyTokens))
	mux.HandleFunc("POST /api/v1/me/tokens", s.requireAuth(s.handleCreateMyToken))
	mux.HandleFunc("DELETE /api/v1/me/tokens/{id}", s.requireAuth(s.handleRevokeMyToken))

	// Grupos & Membros (RBAC)
	mux.HandleFunc("GET /api/v1/groups", s.requireAuth(s.handleListGroups))
	mux.HandleFunc("GET /api/v1/members", s.requireAuth(s.handleListMembers))
	mux.HandleFunc("POST /api/v1/members", s.requireAuth(s.handleInviteMember))
	mux.HandleFunc("DELETE /api/v1/members/{id}", s.requireAuth(s.handleDeleteMember))
	mux.HandleFunc("POST /api/v1/members/{id}/roles", s.requireAuth(s.handleUpsertMemberRole))
	mux.HandleFunc("DELETE /api/v1/members/{id}/roles/{roleId}", s.requireAuth(s.handleDeleteMemberRole))

	// Projects
	mux.HandleFunc("GET /api/v1/projects", s.requireAuth(s.handleListProjects))
	mux.HandleFunc("POST /api/v1/projects", s.requireAuth(s.handleCreateProject))
	mux.HandleFunc("GET /api/v1/projects/{id}", s.requireAuth(s.handleGetProject))
	mux.HandleFunc("PATCH /api/v1/projects/{id}", s.requireAuth(s.handleUpdateProject))
	mux.HandleFunc("POST /api/v1/projects/{id}/collect", s.requireAuth(s.handleCollectProject))
	mux.HandleFunc("GET /api/v1/projects/{id}/dependencies", s.requireAuth(s.handleListProjectDependencies))
	mux.HandleFunc("GET /api/v1/projects/{id}/members", s.requireAuth(s.handleListProjectMembers))
	mux.HandleFunc("POST /api/v1/projects/{id}/members", s.requireAuth(s.handleAddProjectMember))
	mux.HandleFunc("POST /api/v1/projects/{id}/tokens", s.requireAuth(s.handleCreateProjectToken))
	mux.HandleFunc("DELETE /api/v1/projects/{id}/tokens/{tokenId}", s.requireAuth(s.handleRevokeProjectToken))

	// Findings
	mux.HandleFunc("GET /api/v1/findings", s.requireAuth(s.handleListFindings))
	mux.HandleFunc("GET /api/v1/findings/{id}", s.requireAuth(s.handleGetFinding))
	mux.HandleFunc("PATCH /api/v1/findings/{id}", s.requireAuth(s.handlePatchFinding))

	// Leaked secrets
	mux.HandleFunc("GET /api/v1/secret-key", s.requireAuth(s.handleGetSecretKey))
	mux.HandleFunc("POST /api/v1/secret-key", s.requireAuth(s.handleRotateSecretKey))
	mux.HandleFunc("GET /api/v1/secret-findings", s.requireAuth(s.handleListSecretFindings))
	mux.HandleFunc("GET /api/v1/secret-findings/{id}", s.requireAuth(s.handleGetSecretFinding))
	mux.HandleFunc("PATCH /api/v1/secret-findings/{id}", s.requireAuth(s.handlePatchSecretFinding))
	mux.HandleFunc("GET /api/v1/projects/{id}/secret-exceptions", s.requireAuth(s.handleListSecretExceptions))
	mux.HandleFunc("POST /api/v1/projects/{id}/secret-exceptions", s.requireAuth(s.handleCreateSecretException))
	mux.HandleFunc("DELETE /api/v1/projects/{id}/secret-exceptions/{exceptionId}", s.requireAuth(s.handleDeleteSecretException))

	// Sync / Sources / Live events
	mux.HandleFunc("GET /api/v1/reports/summary", s.requireAuth(s.handleReportSummary))
	mux.HandleFunc("GET /api/v1/reports/export", s.requireAuth(s.handleReportExport))

	mux.HandleFunc("GET /api/v1/events", s.requireAuth(s.handleEvents))
	mux.HandleFunc("GET /api/v1/sources", s.requireAuth(s.handleListSources))
	mux.HandleFunc("POST /api/v1/sync", s.requireAuth(s.handleTriggerSync))

	// Git credentials
	mux.HandleFunc("GET /api/v1/git-credentials", s.requireAuth(s.handleListGitCredentials))
	mux.HandleFunc("POST /api/v1/git-credentials", s.requireAuth(s.handleCreateGitCredential))
	mux.HandleFunc("PATCH /api/v1/git-credentials/{id}", s.requireAuth(s.handleUpdateGitCredential))
	mux.HandleFunc("DELETE /api/v1/git-credentials/{id}", s.requireAuth(s.handleDeleteGitCredential))

	// Alerts
	mux.HandleFunc("GET /api/v1/alert-channels", s.requireAuth(s.handleListAlertChannels))
	mux.HandleFunc("POST /api/v1/alert-channels", s.requireAuth(s.handleCreateAlertChannel))
	mux.HandleFunc("POST /api/v1/alert-channels/{id}/test", s.requireAuth(s.handleTestAlertChannel))
	mux.HandleFunc("DELETE /api/v1/alert-channels/{id}", s.requireAuth(s.handleDeleteAlertChannel))
	mux.HandleFunc("GET /api/v1/alert-rules", s.requireAuth(s.handleListAlertRules))
	mux.HandleFunc("POST /api/v1/alert-rules", s.requireAuth(s.handleCreateAlertRule))
	mux.HandleFunc("DELETE /api/v1/alert-rules/{id}", s.requireAuth(s.handleDeleteAlertRule))

	if s.webDistDir != "" {
		mux.Handle("/", spaHandler(s.webDistDir))
	}

	return corsMiddleware(s.logMiddleware(mux))
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

func (s *Server) logMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		s.logger.Info("http", "method", r.Method, "path", r.URL.Path, "status", rec.status)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if err := s.store.Ping(r.Context()); err != nil {
		s.logger.Error("healthcheck falhou", "error", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "db": "disconnected"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "db": "connected"})
}
