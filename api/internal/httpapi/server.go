package httpapi

import (
	"log/slog"
	"net/http"

	"github.com/google/uuid"

	"warden/api/internal/alerts"
	"warden/api/internal/auth"
	"warden/api/internal/crypto"
	"warden/api/internal/evaluator"
	"warden/api/internal/githubapp"
	"warden/api/internal/ingest"
	"warden/api/internal/posture"
	"warden/api/internal/pull"
	"warden/api/internal/remediation"
	"warden/api/internal/safenet"
	"warden/api/internal/secscan"
	"warden/api/internal/store"
)

// Version is set at build time with -ldflags "-X warden/api/internal/httpapi.Version=...".
// It stays behind auth so anonymous clients can't fingerprint the release.
var Version = "dev"

type Server struct {
	store                   *store.Store
	secrets                 *crypto.SecretBox
	auth                    *auth.Service
	ingest                  *ingest.Service
	evaluator               *evaluator.Service
	pull                    *pull.Service
	alerts                  *alerts.Service
	remediation             *remediation.Service
	secscan                 *secscan.Service
	posture                 *posture.Service
	githubApps              *githubapp.Client
	integrationNetOpts      safenet.TransportOptions
	integrationAllowedHosts []string
	workerToken             string
	events                  *eventBroker
	webDistDir              string
	logger                  *slog.Logger
}

func NewServer(
	st *store.Store,
	secrets *crypto.SecretBox,
	authSvc *auth.Service,
	ing *ingest.Service,
	eval *evaluator.Service,
	pullSvc *pull.Service,
	alertSvc *alerts.Service,
	remediationSvc *remediation.Service,
	githubApps *githubapp.Client,
	workerToken string,
	webDistDir string,
	logger *slog.Logger,
) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	if remediationSvc == nil {
		remediationSvc = remediation.NewService(st, secrets, githubApps)
	}
	secscanSvc := secscan.NewService(st)
	srv := &Server{
		store:       st,
		secrets:     secrets,
		auth:        authSvc,
		ingest:      ing,
		evaluator:   eval,
		pull:        pullSvc,
		alerts:      alertSvc,
		remediation: remediationSvc,
		secscan:     secscanSvc,
		posture:     posture.NewService(st, secscanSvc, secrets, false, logger),
		githubApps:  githubApps,
		workerToken: workerToken,
		events:      newEventBroker(),
		webDistDir:  webDistDir,
		logger:      logger,
	}
	remediationSvc.SetOnUpdate(func(orgID, projectID uuid.UUID) {
		pid := projectID
		srv.NotifyUpdate(orgID, "remediation_updated", &pid)
	})
	return srv
}

// SetPostureService overrides the default posture auditor service (for custom SSRF/private network settings).
func (s *Server) SetPostureService(p *posture.Service) {
	if p != nil {
		s.posture = p
	}
}

// SetIntegrationNetOptions configures SSRF allowlisting and TLS settings for external integration connections.
func (s *Server) SetIntegrationNetOptions(opts safenet.TransportOptions, allowedHosts []string) {
	s.integrationNetOpts = opts
	s.integrationAllowedHosts = append([]string(nil), allowedHosts...)
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Public
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("GET /api/v1/auth/providers", s.handleAuthProviders)
	mux.HandleFunc("GET /api/v1/auth/google/start", s.handleGoogleStart)
	mux.HandleFunc("GET /api/v1/auth/google/callback", s.handleGoogleCallback)
	mux.HandleFunc("POST /api/v1/auth/logout", s.handleAuthLogout)
	mux.HandleFunc("POST /api/v1/auth/dev/login", s.handleDevLogin)

	// CI ingest (authenticated with a project ingest_token)
	mux.HandleFunc("POST /api/v1/ingest", s.handleIngest)
	mux.HandleFunc("POST /api/v1/ingest/sarif", s.handleIngestSARIF)

	// Session / personal tokens
	mux.HandleFunc("GET /api/v1/auth/me", s.requireAuth(s.handleAuthMe))
	mux.HandleFunc("GET /api/v1/version", s.requireAuth(s.handleVersion))
	mux.HandleFunc("GET /api/v1/me/tokens", s.requireAuth(s.handleListMyTokens))
	mux.HandleFunc("POST /api/v1/me/tokens", s.requireAuth(s.handleCreateMyToken))
	mux.HandleFunc("DELETE /api/v1/me/tokens/{id}", s.requireAuth(s.handleRevokeMyToken))

	// Groups & members (RBAC)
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
	mux.HandleFunc("GET /api/v1/projects/{id}/targets", s.requireAuth(s.handleListProjectTargets))
	mux.HandleFunc("POST /api/v1/projects/{id}/targets", s.requireAuth(s.handleCreateProjectTarget))
	mux.HandleFunc("PATCH /api/v1/projects/{id}/targets/{targetId}", s.requireAuth(s.handleUpdateProjectTarget))
	mux.HandleFunc("DELETE /api/v1/projects/{id}/targets/{targetId}", s.requireAuth(s.handleDeleteProjectTarget))
	mux.HandleFunc("POST /api/v1/projects/{id}/targets/{targetId}/verify", s.requireAuth(s.handleVerifyProjectTarget))
	mux.HandleFunc("POST /api/v1/projects/{id}/targets/{targetId}/scan", s.requireAuth(s.handleScanProjectTarget))

	// Findings
	mux.HandleFunc("GET /api/v1/findings", s.requireAuth(s.handleListFindings))
	mux.HandleFunc("GET /api/v1/findings/{id}", s.requireAuth(s.handleGetFinding))
	mux.HandleFunc("PATCH /api/v1/findings/{id}", s.requireAuth(s.handlePatchFinding))

	// Security scans & findings (SARIF / posture / DAST)
	mux.HandleFunc("GET /api/v1/security-scans", s.requireAuth(s.handleListSecurityScans))
	mux.HandleFunc("GET /api/v1/security-scans/{id}", s.requireAuth(s.handleGetSecurityScan))
	mux.HandleFunc("POST /api/v1/security-scans/{id}/cancel", s.requireAuth(s.handleCancelSecurityScan))
	mux.HandleFunc("GET /api/v1/security-findings", s.requireAuth(s.handleListSecurityFindings))
	mux.HandleFunc("GET /api/v1/security-findings/{id}", s.requireAuth(s.handleGetSecurityFinding))
	mux.HandleFunc("PATCH /api/v1/security-findings/{id}", s.requireAuth(s.handlePatchSecurityFinding))

	// Sync / Sources / Live events
	mux.HandleFunc("GET /api/v1/reports/summary", s.requireAuth(s.handleReportSummary))
	mux.HandleFunc("GET /api/v1/reports/export", s.requireAuth(s.handleReportExport))

	mux.HandleFunc("GET /api/v1/events", s.requireAuth(s.handleEvents))
	mux.HandleFunc("GET /api/v1/activity", s.requireAuth(s.handleListActivity))
	mux.HandleFunc("POST /api/v1/activity/seen", s.requireAuth(s.handleMarkActivitySeen))
	mux.HandleFunc("GET /api/v1/sources", s.requireAuth(s.handleListSources))
	mux.HandleFunc("POST /api/v1/sync", s.requireAuth(s.handleTriggerSync))

	// Git credentials
	mux.HandleFunc("GET /api/v1/git-credentials", s.requireAuth(s.handleListGitCredentials))
	mux.HandleFunc("POST /api/v1/git-credentials", s.requireAuth(s.handleCreateGitCredential))
	mux.HandleFunc("PATCH /api/v1/git-credentials/{id}", s.requireAuth(s.handleUpdateGitCredential))
	mux.HandleFunc("DELETE /api/v1/git-credentials/{id}", s.requireAuth(s.handleDeleteGitCredential))

	// Integration connections (Jira, Linear, GitLab)
	mux.HandleFunc("GET /api/v1/integrations", s.requireAuth(s.handleListIntegrations))
	mux.HandleFunc("POST /api/v1/integrations", s.requireAuth(s.handleCreateIntegration))
	mux.HandleFunc("PATCH /api/v1/integrations/{id}", s.requireAuth(s.handleUpdateIntegration))
	mux.HandleFunc("POST /api/v1/integrations/{id}/test", s.requireAuth(s.handleTestIntegration))
	mux.HandleFunc("POST /api/v1/integrations/{id}/rotate", s.requireAuth(s.handleRotateIntegration))
	mux.HandleFunc("POST /api/v1/integrations/{id}/revoke", s.requireAuth(s.handleRevokeIntegration))
	mux.HandleFunc("DELETE /api/v1/integrations/{id}", s.requireAuth(s.handleDeleteIntegration))
	mux.HandleFunc("GET /api/v1/integrations/{id}/containers", s.requireAuth(s.handleListIntegrationContainers))
	mux.HandleFunc("GET /api/v1/integrations/{id}/issues", s.requireAuth(s.handleSearchIntegrationIssues))
	mux.HandleFunc("GET /api/v1/integrations/{id}/issues/lookup", s.requireAuth(s.handleLookupIntegrationIssue))

	// Coding agent profiles
	mux.HandleFunc("GET /api/v1/agent-profiles", s.requireAuth(s.handleListAgentProfiles))
	mux.HandleFunc("POST /api/v1/agent-profiles", s.requireAuth(s.handleCreateAgentProfile))
	mux.HandleFunc("PATCH /api/v1/agent-profiles/{id}", s.requireAuth(s.handleUpdateAgentProfile))
	mux.HandleFunc("DELETE /api/v1/agent-profiles/{id}", s.requireAuth(s.handleDeleteAgentProfile))

	// Automated remediation runs
	mux.HandleFunc("POST /api/v1/projects/{id}/remediations", s.requireAuth(s.handleTriggerRemediation))
	mux.HandleFunc("GET /api/v1/remediations", s.requireAuth(s.handleListRemediations))
	mux.HandleFunc("GET /api/v1/remediations/{id}", s.requireAuth(s.handleGetRemediation))
	mux.HandleFunc("GET /api/v1/remediations/{id}/logs", s.requireAuth(s.handleGetRemediationLogs))
	mux.HandleFunc("POST /api/v1/remediations/{id}/cancel", s.requireAuth(s.handleCancelRemediation))

	// Remediation & security scan worker endpoints
	mux.HandleFunc("POST /api/v1/worker/remediations/claim", s.requireWorkerAuth(s.handleWorkerClaimRemediation))
	mux.HandleFunc("PATCH /api/v1/worker/remediations/{id}", s.requireWorkerAuth(s.handleWorkerUpdateRemediation))
	mux.HandleFunc("POST /api/v1/worker/remediations/{id}/logs", s.requireWorkerAuth(s.handleWorkerAppendRemediationLog))
	mux.HandleFunc("GET /api/v1/worker/remediations/{id}/status", s.requireWorkerAuth(s.handleWorkerRemediationStatus))
	mux.HandleFunc("POST /api/v1/worker/remediations/{id}/github-token", s.requireWorkerAuth(s.handleWorkerRefreshGitHubToken))
	mux.HandleFunc("POST /api/v1/worker/scans/claim", s.requireWorkerAuth(s.handleWorkerClaimSecurityScan))
	mux.HandleFunc("PATCH /api/v1/worker/scans/{id}", s.requireWorkerAuth(s.handleWorkerUpdateSecurityScan))
	mux.HandleFunc("GET /api/v1/worker/scans/{id}/status", s.requireWorkerAuth(s.handleWorkerSecurityScanStatus))
	mux.HandleFunc("POST /api/v1/worker/scans/{id}/report", s.requireWorkerAuth(s.handleWorkerSubmitSecurityScanReport))

	// Alerts
	mux.HandleFunc("GET /api/v1/alert-channels", s.requireAuth(s.handleListAlertChannels))
	mux.HandleFunc("POST /api/v1/alert-channels", s.requireAuth(s.handleCreateAlertChannel))
	mux.HandleFunc("PATCH /api/v1/alert-channels/{id}", s.requireAuth(s.handleUpdateAlertChannel))
	mux.HandleFunc("POST /api/v1/alert-channels/{id}/test", s.requireAuth(s.handleTestAlertChannel))
	mux.HandleFunc("DELETE /api/v1/alert-channels/{id}", s.requireAuth(s.handleDeleteAlertChannel))
	mux.HandleFunc("GET /api/v1/alert-rules", s.requireAuth(s.handleListAlertRules))
	mux.HandleFunc("POST /api/v1/alert-rules", s.requireAuth(s.handleCreateAlertRule))
	mux.HandleFunc("PATCH /api/v1/alert-rules/{id}", s.requireAuth(s.handleUpdateAlertRule))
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
		s.logger.Error("healthcheck failed", "error", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "db": "disconnected"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "db": "connected"})
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"version": Version})
}
