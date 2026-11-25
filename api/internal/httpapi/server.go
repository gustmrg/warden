package httpapi

import (
	"log/slog"
	"net/http"

	"warden/api/internal/alerts"
	"warden/api/internal/crypto"
	"warden/api/internal/evaluator"
	"warden/api/internal/ingest"
	"warden/api/internal/pull"
	"warden/api/internal/store"
)

type Server struct {
	store      *store.Store
	secrets    *crypto.SecretBox
	ingest     *ingest.Service
	evaluator  *evaluator.Service
	pull       *pull.Service
	alerts     *alerts.Service
	webDistDir string
	logger     *slog.Logger
}

func NewServer(
	st *store.Store,
	secrets *crypto.SecretBox,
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
		ingest:     ing,
		evaluator:  eval,
		pull:       pullSvc,
		alerts:     alertSvc,
		webDistDir: webDistDir,
		logger:     logger,
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /health", s.handleHealth)

	// Projects
	mux.HandleFunc("GET /api/v1/projects", s.handleListProjects)
	mux.HandleFunc("POST /api/v1/projects", s.handleCreateProject)
	mux.HandleFunc("GET /api/v1/projects/{id}", s.handleGetProject)
	mux.HandleFunc("PATCH /api/v1/projects/{id}", s.handleUpdateProject)
	mux.HandleFunc("POST /api/v1/projects/{id}/collect", s.handleCollectProject)
	mux.HandleFunc("GET /api/v1/projects/{id}/dependencies", s.handleListProjectDependencies)
	mux.HandleFunc("POST /api/v1/projects/{id}/tokens", s.handleCreateProjectToken)
	mux.HandleFunc("DELETE /api/v1/projects/{id}/tokens/{tokenId}", s.handleRevokeProjectToken)

	// Ingest
	mux.HandleFunc("POST /api/v1/ingest", s.handleIngest)

	// Findings
	mux.HandleFunc("GET /api/v1/findings", s.handleListFindings)
	mux.HandleFunc("GET /api/v1/findings/{id}", s.handleGetFinding)
	mux.HandleFunc("PATCH /api/v1/findings/{id}", s.handlePatchFinding)

	// Sync / Sources
	mux.HandleFunc("GET /api/v1/sources", s.handleListSources)
	mux.HandleFunc("POST /api/v1/sync", s.handleTriggerSync)

	// Alerts
	mux.HandleFunc("GET /api/v1/alert-channels", s.handleListAlertChannels)
	mux.HandleFunc("POST /api/v1/alert-channels", s.handleCreateAlertChannel)
	mux.HandleFunc("POST /api/v1/alert-channels/{id}/test", s.handleTestAlertChannel)
	mux.HandleFunc("DELETE /api/v1/alert-channels/{id}", s.handleDeleteAlertChannel)
	mux.HandleFunc("GET /api/v1/alert-rules", s.handleListAlertRules)
	mux.HandleFunc("POST /api/v1/alert-rules", s.handleCreateAlertRule)
	mux.HandleFunc("DELETE /api/v1/alert-rules/{id}", s.handleDeleteAlertRule)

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
