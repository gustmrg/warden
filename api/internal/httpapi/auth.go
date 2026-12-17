package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"warden/api/internal/auth"
	"warden/api/internal/crypto"
	"warden/api/internal/store/sqlc"
)

const (
	sessionCookieName   = "warden_session"
	oauthStateCookie    = "warden_oauth_state"
	oauthStateMaxAgeSec = 600
)

type principalCtxKey struct{}

func withPrincipal(ctx context.Context, p auth.Principal) context.Context {
	return context.WithValue(ctx, principalCtxKey{}, p)
}

func principalFromContext(ctx context.Context) (auth.Principal, bool) {
	p, ok := ctx.Value(principalCtxKey{}).(auth.Principal)
	return p, ok
}

type roleAssignmentDTO struct {
	ID        uuid.UUID          `json:"id"`
	Role      sqlc.UserRole      `json:"role"`
	ScopeType sqlc.RoleScopeType `json:"scopeType"`
	ScopeID   uuid.UUID          `json:"scopeId"`
}

type authUserDTO struct {
	ID          uuid.UUID           `json:"id"`
	Email       string              `json:"email"`
	Name        string              `json:"name"`
	AvatarURL   *string             `json:"avatarUrl"`
	Initials    string              `json:"initials"`
	LastLoginAt *time.Time          `json:"lastLoginAt"`
	CreatedAt   time.Time           `json:"createdAt"`
	Roles       []roleAssignmentDTO `json:"roles"`
}

func userInitials(name, email string) string {
	src := strings.TrimSpace(name)
	if src == "" {
		src = strings.Split(email, "@")[0]
	}
	parts := strings.Fields(src)
	if len(parts) >= 2 {
		r1 := []rune(parts[0])
		r2 := []rune(parts[len(parts)-1])
		return strings.ToUpper(string(r1[0]) + string(r2[0]))
	}
	runes := []rune(src)
	if len(runes) >= 2 {
		return strings.ToUpper(string(runes[:2]))
	}
	if len(runes) == 1 {
		return strings.ToUpper(string(runes[0]))
	}
	return "U"
}

func toAuthUserDTO(u sqlc.AppUser, roles []sqlc.RoleAssignment) authUserDTO {
	outRoles := make([]roleAssignmentDTO, 0, len(roles))
	for _, r := range roles {
		outRoles = append(outRoles, roleAssignmentDTO{
			ID:        r.ID,
			Role:      r.Role,
			ScopeType: r.ScopeType,
			ScopeID:   r.ScopeID,
		})
	}
	return authUserDTO{
		ID:          u.ID,
		Email:       u.Email,
		Name:        u.Name,
		AvatarURL:   u.AvatarUrl,
		Initials:    userInitials(u.Name, u.Email),
		LastLoginAt: u.LastLoginAt,
		CreatedAt:   u.CreatedAt,
		Roles:       outRoles,
	}
}

func isHTTPSRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func requestOrigin(r *http.Request) string {
	scheme := "http"
	if isHTTPSRequest(r) {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func sanitizeNextPath(next string) string {
	next = strings.TrimSpace(next)
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		return "/vulnerabilities"
	}
	return next
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()

		var (
			p   auth.Principal
			err error
		)

		authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(authHeader, "Bearer ") {
			rawToken := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
			p, err = s.auth.AuthenticateAPIToken(ctx, rawToken)
		} else if c, cerr := r.Cookie(sessionCookieName); cerr == nil && c.Value != "" {
			var renewedUntil time.Time
			p, renewedUntil, err = s.auth.AuthenticateSession(ctx, c.Value)
			if err == nil && !renewedUntil.IsZero() {
				setSessionCookie(w, r, c.Value, renewedUntil)
			}
		} else {
			err = auth.ErrInvalidToken
		}

		if err != nil {
			if errors.Is(err, auth.ErrInvalidToken) {
				writeError(w, http.StatusUnauthorized, "Authentication required")
				return
			}
			s.logger.Error("authenticate request", "error", err)
			writeError(w, http.StatusInternalServerError, "Failed to validate authentication")
			return
		}

		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if !p.CanWriteToken() {
				writeError(w, http.StatusForbidden, "Token does not have write permission")
				return
			}
		}

		next(w, r.WithContext(withPrincipal(ctx, p)))
	}
}

func (s *Server) handleAuthProviders(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"google": s.auth.GoogleConfigured(),
		"dev":    s.auth.DevLoginEnabled(),
	})
}

type oauthStatePayload struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Next     string `json:"next"`
}

func (s *Server) handleGoogleStart(w http.ResponseWriter, r *http.Request) {
	if !s.auth.GoogleConfigured() {
		http.Redirect(w, r, s.auth.PublicWebURL()+"/login?error=sso_not_configured", http.StatusFound)
		return
	}

	state, err := crypto.GenerateRandomBase64URL(24)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to start authentication")
		return
	}
	nonce, err := crypto.GenerateRandomBase64URL(24)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to start authentication")
		return
	}
	verifier, err := crypto.GenerateRandomBase64URL(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to start authentication")
		return
	}

	nextPath := sanitizeNextPath(r.URL.Query().Get("next"))
	payloadBytes, _ := json.Marshal(oauthStatePayload{
		State:    state,
		Nonce:    nonce,
		Verifier: verifier,
		Next:     nextPath,
	})

	callbackURL := s.auth.CallbackURL(requestOrigin(r))
	authURL, err := s.auth.GoogleAuthCodeURL(r.Context(), callbackURL, state, nonce, verifier)
	if err != nil {
		s.logger.Error("build Google OIDC URL", "error", err)
		http.Redirect(w, r, s.auth.PublicWebURL()+"/login?error=oidc_error", http.StatusFound)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     oauthStateCookie,
		Value:    base64.RawURLEncoding.EncodeToString(payloadBytes),
		Path:     "/api/v1/auth/google",
		MaxAge:   oauthStateMaxAgeSec,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isHTTPSRequest(r),
	})

	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) handleGoogleCallback(w http.ResponseWriter, r *http.Request) {
	redirectError := func(code string) {
		http.Redirect(w, r, s.auth.PublicWebURL()+"/login?error="+url.QueryEscape(code), http.StatusFound)
	}

	// Clear the temporary state cookie
	http.SetCookie(w, &http.Cookie{
		Name:     oauthStateCookie,
		Value:    "",
		Path:     "/api/v1/auth/google",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isHTTPSRequest(r),
	})

	if qErr := r.URL.Query().Get("error"); qErr != "" {
		redirectError("oauth_cancelled")
		return
	}

	stateCookie, err := r.Cookie(oauthStateCookie)
	if err != nil || stateCookie.Value == "" {
		redirectError("invalid_state")
		return
	}
	rawPayload, err := base64.RawURLEncoding.DecodeString(stateCookie.Value)
	if err != nil {
		redirectError("invalid_state")
		return
	}
	var st oauthStatePayload
	if err := json.Unmarshal(rawPayload, &st); err != nil {
		redirectError("invalid_state")
		return
	}

	if r.URL.Query().Get("state") == "" || r.URL.Query().Get("state") != st.State {
		redirectError("invalid_state")
		return
	}

	code := r.URL.Query().Get("code")
	if code == "" {
		redirectError("missing_code")
		return
	}

	ctx := r.Context()
	callbackURL := s.auth.CallbackURL(requestOrigin(r))
	claims, err := s.auth.ExchangeGoogleCode(ctx, callbackURL, code, st.Nonce, st.Verifier)
	if err != nil {
		s.logger.Warn("Google OIDC callback failed", "error", err)
		redirectError("oidc_error")
		return
	}

	user, err := s.auth.CompleteOIDCLogin(ctx, auth.ProviderGoogle, claims)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrAccessDenied):
			redirectError("access_denied")
		case errors.Is(err, auth.ErrEmailNotVerified):
			redirectError("email_not_verified")
		default:
			s.logger.Error("complete Google login", "error", err)
			redirectError("login_failed")
		}
		return
	}

	if err := s.startSession(w, r, user.ID); err != nil {
		s.logger.Error("create session", "error", err)
		redirectError("login_failed")
		return
	}

	http.Redirect(w, r, s.auth.PublicWebURL()+sanitizeNextPath(st.Next), http.StatusFound)
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, userID uuid.UUID) error {
	rawSession, expiresAt, err := s.auth.CreateSession(r.Context(), userID, r.UserAgent())
	if err != nil {
		return err
	}
	setSessionCookie(w, r, rawSession, expiresAt)
	return nil
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, rawSession string, expiresAt time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    rawSession,
		Path:     "/",
		Expires:  expiresAt,
		MaxAge:   int(time.Until(expiresAt).Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isHTTPSRequest(r),
	})
}

func (s *Server) handleDevLogin(w http.ResponseWriter, r *http.Request) {
	if !s.auth.DevLoginEnabled() {
		writeError(w, http.StatusNotFound, "Not found")
		return
	}
	var body struct {
		Email string `json:"email"`
		Name  string `json:"name"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	user, err := s.auth.CompleteDevLogin(r.Context(), body.Email, body.Name)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrInvalidEmail):
			writeError(w, http.StatusBadRequest, "Enter a valid email address")
		case errors.Is(err, auth.ErrAccessDenied):
			writeError(w, http.StatusForbidden, "This email has not been invited. Sign in as an admin and invite it under Members.")
		default:
			s.logger.Error("dev login failed", "error", err)
			writeError(w, http.StatusInternalServerError, "Sign-in failed")
		}
		return
	}

	if err := s.startSession(w, r, user.ID); err != nil {
		s.logger.Error("create session", "error", err)
		writeError(w, http.StatusInternalServerError, "Sign-in failed")
		return
	}
	roles, err := s.store.Queries.ListRoleAssignmentsByUser(r.Context(), user.ID)
	if err != nil {
		s.logger.Error("dev login: list roles failed", "error", err)
		writeError(w, http.StatusInternalServerError, "Sign-in failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": toAuthUserDTO(user, roles)})
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	p, ok := principalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user":       toAuthUserDTO(p.User, p.Roles),
		"authMethod": p.AuthMethod,
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		_ = s.auth.DeleteSession(r.Context(), c.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isHTTPSRequest(r),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type userAPITokenDTO struct {
	ID          uuid.UUID  `json:"id"`
	Name        string     `json:"name"`
	TokenPrefix string     `json:"tokenPrefix"`
	Scopes      []string   `json:"scopes"`
	ExpiresAt   *time.Time `json:"expiresAt"`
	RevokedAt   *time.Time `json:"revokedAt"`
	LastUsedAt  *time.Time `json:"lastUsedAt"`
	CreatedAt   time.Time  `json:"createdAt"`
}

func (s *Server) handleListMyTokens(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFromContext(r.Context())
	rows, err := s.store.Queries.ListUserAPITokens(r.Context(), p.User.ID)
	if err != nil {
		s.logger.Error("list personal tokens", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list tokens")
		return
	}
	items := make([]userAPITokenDTO, 0, len(rows))
	for _, t := range rows {
		scopes := t.Scopes
		if scopes == nil {
			scopes = []string{auth.ScopeRead}
		}
		items = append(items, userAPITokenDTO{
			ID:          t.ID,
			Name:        t.Name,
			TokenPrefix: t.TokenPrefix,
			Scopes:      scopes,
			ExpiresAt:   t.ExpiresAt,
			RevokedAt:   t.RevokedAt,
			LastUsedAt:  t.LastUsedAt,
			CreatedAt:   t.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": items})
}

func (s *Server) handleCreateMyToken(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFromContext(r.Context())
	var body struct {
		Name          string   `json:"name"`
		Scopes        []string `json:"scopes"`
		ExpiresInDays *int     `json:"expiresInDays"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}
	name := strings.TrimSpace(body.Name)
	if len(name) < 1 || len(name) > 80 {
		writeError(w, http.StatusBadRequest, "Token name must be between 1 and 80 characters")
		return
	}

	scopes := []string{auth.ScopeRead}
	if len(body.Scopes) > 0 {
		scopes = nil
		for _, sc := range body.Scopes {
			sc = strings.TrimSpace(sc)
			if sc != auth.ScopeRead && sc != auth.ScopeWrite {
				writeError(w, http.StatusBadRequest, "Invalid scope: use read or write")
				return
			}
			if !slices.Contains(scopes, sc) {
				scopes = append(scopes, sc)
			}
		}
		if !slices.Contains(scopes, auth.ScopeRead) {
			scopes = append([]string{auth.ScopeRead}, scopes...)
		}
	}

	var expiresAt *time.Time
	if body.ExpiresInDays != nil {
		if *body.ExpiresInDays < 1 || *body.ExpiresInDays > 365 {
			writeError(w, http.StatusBadRequest, "expiresInDays must be between 1 and 365")
			return
		}
		t := time.Now().UTC().Add(time.Duration(*body.ExpiresInDays) * 24 * time.Hour)
		expiresAt = &t
	}

	rawToken, prefix, hash, err := crypto.GenerateUserAPIToken()
	if err != nil {
		s.logger.Error("generate personal token", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to generate token")
		return
	}

	rec, err := s.store.Queries.CreateUserAPIToken(r.Context(), sqlc.CreateUserAPITokenParams{
		UserID:      p.User.ID,
		Name:        name,
		TokenPrefix: prefix,
		TokenHash:   hash,
		Scopes:      scopes,
		ExpiresAt:   expiresAt,
	})
	if err != nil {
		s.logger.Error("save personal token", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to create token")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"token": rawToken,
		"record": userAPITokenDTO{
			ID:          rec.ID,
			Name:        rec.Name,
			TokenPrefix: rec.TokenPrefix,
			Scopes:      rec.Scopes,
			ExpiresAt:   rec.ExpiresAt,
			RevokedAt:   rec.RevokedAt,
			LastUsedAt:  rec.LastUsedAt,
			CreatedAt:   rec.CreatedAt,
		},
	})
}

func (s *Server) handleRevokeMyToken(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFromContext(r.Context())
	tokenID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Token not found")
		return
	}
	revokedID, err := s.store.Queries.RevokeUserAPIToken(r.Context(), sqlc.RevokeUserAPITokenParams{
		ID:     tokenID,
		UserID: p.User.ID,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Token not found")
		return
	}
	if err != nil {
		s.logger.Error("revoke personal token", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to revoke token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "id": revokedID})
}
