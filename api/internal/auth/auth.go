package auth

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"

	"warden/api/internal/crypto"
	"warden/api/internal/store"
	"warden/api/internal/store/sqlc"
)

const (
	ProviderGoogle    = "google"
	ProviderDev       = "dev"
	GoogleIssuerURL   = "https://accounts.google.com"
	ScopeRead         = "read"
	ScopeWrite        = "write"
	DefaultSessionTTL = 7 * 24 * time.Hour
	// MaxSessionLifetime caps sliding renewal so a stolen cookie that keeps
	// being used still dies; sign-in is required again after this long.
	MaxSessionLifetime = 30 * 24 * time.Hour
)

var (
	ErrAccessDenied        = errors.New("access not authorized for this email")
	ErrEmailNotVerified    = errors.New("email not verified by the provider")
	ErrProviderUnavailable = errors.New("SSO provider not configured")
	ErrInvalidToken        = errors.New("invalid or expired credential")
	ErrInvalidEmail        = errors.New("invalid email address")
)

type Options struct {
	GoogleClientID      string
	GoogleClientSecret  string
	CallbackURL         string
	PublicWebURL        string
	BootstrapAdminEmail string
	AllowedDomains      []string
	SessionTTL          time.Duration
	DevLogin            bool
}

type Principal struct {
	User        sqlc.AppUser
	Roles       []sqlc.RoleAssignment
	AuthMethod  string // "session" | "api_token"
	TokenScopes []string
}

func RoleRank(role sqlc.UserRole) int {
	switch role {
	case sqlc.UserRoleAdmin:
		return 3
	case sqlc.UserRoleMaintainer:
		return 2
	case sqlc.UserRoleReader:
		return 1
	default:
		return 0
	}
}

func (p Principal) IsAdminInOrg(orgID uuid.UUID) bool {
	for _, r := range p.Roles {
		if r.Role == sqlc.UserRoleAdmin && r.ScopeType == sqlc.RoleScopeTypeOrganization && r.ScopeID == orgID {
			return true
		}
	}
	return false
}

func (p Principal) IsAdmin() bool {
	if p.User.OrganizationID != uuid.Nil {
		return p.IsAdminInOrg(p.User.OrganizationID)
	}
	for _, r := range p.Roles {
		if r.Role == sqlc.UserRoleAdmin && r.ScopeType == sqlc.RoleScopeTypeOrganization {
			return true
		}
	}
	return false
}

func (p Principal) IsMaintainerSomewhere() bool {
	for _, r := range p.Roles {
		if RoleRank(r.Role) >= RoleRank(sqlc.UserRoleMaintainer) {
			return true
		}
	}
	return false
}

// RoleInProject returns the user's highest effective role in the project (org > group > project).
func (p Principal) RoleInProject(orgID, groupID, projectID uuid.UUID) (sqlc.UserRole, bool) {
	var best sqlc.UserRole
	bestRank := 0
	for _, r := range p.Roles {
		matches := (r.ScopeType == sqlc.RoleScopeTypeOrganization && r.ScopeID == orgID) ||
			(r.ScopeType == sqlc.RoleScopeTypeGroup && r.ScopeID == groupID) ||
			(r.ScopeType == sqlc.RoleScopeTypeProject && r.ScopeID == projectID)
		if !matches {
			continue
		}
		if rk := RoleRank(r.Role); rk > bestRank {
			bestRank = rk
			best = r.Role
		}
	}
	return best, bestRank > 0
}

func (p Principal) CanReadProject(orgID, groupID, projectID uuid.UUID) bool {
	_, ok := p.RoleInProject(orgID, groupID, projectID)
	return ok
}

func (p Principal) CanMaintainProject(orgID, groupID, projectID uuid.UUID) bool {
	role, ok := p.RoleInProject(orgID, groupID, projectID)
	return ok && RoleRank(role) >= RoleRank(sqlc.UserRoleMaintainer)
}

func (p Principal) CanWriteToken() bool {
	if p.AuthMethod != "api_token" {
		return true
	}
	return slices.Contains(p.TokenScopes, ScopeWrite)
}

type OIDCClaims struct {
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
	AvatarURL     string
}

type Service struct {
	store *store.Store
	opts  Options

	mu           sync.Mutex
	oidcProvider *oidc.Provider
	oidcVerifier *oidc.IDTokenVerifier
	oauthCfg     *oauth2.Config
}

func NewService(st *store.Store, opts Options) *Service {
	if opts.SessionTTL <= 0 {
		opts.SessionTTL = DefaultSessionTTL
	}
	opts.BootstrapAdminEmail = strings.ToLower(strings.TrimSpace(opts.BootstrapAdminEmail))
	normalized := make([]string, 0, len(opts.AllowedDomains))
	for _, d := range opts.AllowedDomains {
		d = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(d, "@")))
		if d != "" {
			normalized = append(normalized, d)
		}
	}
	opts.AllowedDomains = normalized
	return &Service{store: st, opts: opts}
}

func (s *Service) GoogleConfigured() bool {
	return s.opts.GoogleClientID != "" && s.opts.GoogleClientSecret != ""
}

func (s *Service) DevLoginEnabled() bool {
	return s.opts.DevLogin
}

// CompleteDevLogin signs in by email alone, for local development and evaluation.
// It goes through the same provisioning rules as SSO (bootstrap admin, invites,
// allowed domains), so RBAC behaves exactly as it will with Google.
func (s *Service) CompleteDevLogin(ctx context.Context, email, name string) (sqlc.AppUser, error) {
	if !s.opts.DevLogin {
		return sqlc.AppUser{}, ErrProviderUnavailable
	}
	email = strings.ToLower(strings.TrimSpace(email))
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address != email {
		return sqlc.AppUser{}, ErrInvalidEmail
	}
	return s.CompleteOIDCLogin(ctx, ProviderDev, OIDCClaims{
		Subject:       email,
		Email:         email,
		EmailVerified: true,
		Name:          strings.TrimSpace(name),
	})
}

func (s *Service) PublicWebURL() string {
	if s.opts.PublicWebURL != "" {
		return s.opts.PublicWebURL
	}
	return "http://localhost:5173"
}

func (s *Service) SessionTTL() time.Duration {
	return s.opts.SessionTTL
}

func (s *Service) CallbackURL(rHostScheme string) string {
	if s.opts.CallbackURL != "" {
		return s.opts.CallbackURL
	}
	if s.opts.PublicWebURL != "" {
		return strings.TrimRight(s.opts.PublicWebURL, "/") + "/api/v1/auth/google/callback"
	}
	return strings.TrimRight(rHostScheme, "/") + "/api/v1/auth/google/callback"
}

func (s *Service) ensureGoogleOIDC(ctx context.Context, callbackURL string) (*oauth2.Config, *oidc.IDTokenVerifier, error) {
	if !s.GoogleConfigured() {
		return nil, nil, ErrProviderUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.oidcProvider == nil {
		provider, err := oidc.NewProvider(ctx, GoogleIssuerURL)
		if err != nil {
			return nil, nil, fmt.Errorf("inicializar provedor Google OIDC: %w", err)
		}
		s.oidcProvider = provider
		s.oidcVerifier = provider.Verifier(&oidc.Config{ClientID: s.opts.GoogleClientID})
	}

	cfg := &oauth2.Config{
		ClientID:     s.opts.GoogleClientID,
		ClientSecret: s.opts.GoogleClientSecret,
		RedirectURL:  callbackURL,
		Endpoint:     s.oidcProvider.Endpoint(),
		Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
	}
	return cfg, s.oidcVerifier, nil
}

func (s *Service) GoogleAuthCodeURL(ctx context.Context, callbackURL, state, nonce, codeVerifier string) (string, error) {
	oauthCfg, _, err := s.ensureGoogleOIDC(ctx, callbackURL)
	if err != nil {
		return "", err
	}
	return oauthCfg.AuthCodeURL(
		state,
		oidc.Nonce(nonce),
		oauth2.S256ChallengeOption(codeVerifier),
		oauth2.SetAuthURLParam("prompt", "select_account"),
	), nil
}

func (s *Service) ExchangeGoogleCode(ctx context.Context, callbackURL, code, expectedNonce, codeVerifier string) (OIDCClaims, error) {
	oauthCfg, verifier, err := s.ensureGoogleOIDC(ctx, callbackURL)
	if err != nil {
		return OIDCClaims{}, err
	}
	tok, err := oauthCfg.Exchange(ctx, code, oauth2.VerifierOption(codeVerifier))
	if err != nil {
		return OIDCClaims{}, fmt.Errorf("exchange authorization code with Google: %w", err)
	}
	rawIDToken, ok := tok.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return OIDCClaims{}, errors.New("id_token missing from Google response")
	}
	idToken, err := verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return OIDCClaims{}, fmt.Errorf("validate Google id_token: %w", err)
	}
	if expectedNonce != "" && idToken.Nonce != expectedNonce {
		return OIDCClaims{}, errors.New("invalid nonce in id_token")
	}

	var claims struct {
		Sub           string `json:"sub"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Name          string `json:"name"`
		Picture       string `json:"picture"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return OIDCClaims{}, fmt.Errorf("read id_token claims: %w", err)
	}

	return OIDCClaims{
		Subject:       claims.Sub,
		Email:         strings.ToLower(strings.TrimSpace(claims.Email)),
		EmailVerified: claims.EmailVerified,
		Name:          strings.TrimSpace(claims.Name),
		AvatarURL:     strings.TrimSpace(claims.Picture),
	}, nil
}

func EmailDomainAllowed(email string, allowedDomains []string) bool {
	if len(allowedDomains) == 0 {
		return false
	}
	parts := strings.Split(strings.ToLower(strings.TrimSpace(email)), "@")
	if len(parts) != 2 || parts[1] == "" {
		return false
	}
	return slices.Contains(allowedDomains, parts[1])
}

// CompleteOIDCLogin applies the authorization/provisioning rules and returns the authenticated user.
func (s *Service) CompleteOIDCLogin(ctx context.Context, provider string, claims OIDCClaims) (sqlc.AppUser, error) {
	if !claims.EmailVerified || claims.Email == "" || claims.Subject == "" {
		return sqlc.AppUser{}, ErrEmailNotVerified
	}

	tenant, err := s.store.EnsureDefaultTenant(ctx)
	if err != nil {
		return sqlc.AppUser{}, err
	}
	orgID := tenant.Organization.ID

	now := time.Now().UTC()
	var avatarPtr *string
	if claims.AvatarURL != "" {
		avatarPtr = &claims.AvatarURL
	}
	displayName := claims.Name
	if displayName == "" {
		displayName = strings.Split(claims.Email, "@")[0]
	}

	var result sqlc.AppUser
	err = s.store.WithTx(ctx, func(q *sqlc.Queries) error {
		// 1. Identity already linked?
		if user, err := q.GetUserByIdentity(ctx, sqlc.GetUserByIdentityParams{
			Provider:        provider,
			ProviderSubject: claims.Subject,
		}); err == nil {
			updated, err := q.UpdateUserProfileOnLogin(ctx, sqlc.UpdateUserProfileOnLoginParams{
				ID:          user.ID,
				Name:        displayName,
				AvatarUrl:   avatarPtr,
				LastLoginAt: &now,
			})
			if err != nil {
				return err
			}
			result = updated
			return nil
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}

		// 2. User already pre-registered (email invite)?
		if invited, err := q.GetUserByOrgAndEmail(ctx, sqlc.GetUserByOrgAndEmailParams{
			OrganizationID: orgID,
			Lower:          claims.Email,
		}); err == nil {
			if err := q.UpsertUserIdentity(ctx, sqlc.UpsertUserIdentityParams{
				UserID:          invited.ID,
				Provider:        provider,
				ProviderSubject: claims.Subject,
			}); err != nil {
				return err
			}
			updated, err := q.UpdateUserProfileOnLogin(ctx, sqlc.UpdateUserProfileOnLoginParams{
				ID:          invited.ID,
				Name:        displayName,
				AvatarUrl:   avatarPtr,
				LastLoginAt: &now,
			})
			if err != nil {
				return err
			}
			result = updated
			return nil
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}

		// 3. Bootstrap the first admin (empty database or email set in BOOTSTRAP_ADMIN_EMAIL)
		totalUsers, err := q.CountUsersByOrg(ctx, orgID)
		if err != nil {
			return err
		}
		isBootstrapAdmin := (s.opts.BootstrapAdminEmail != "" && claims.Email == s.opts.BootstrapAdminEmail) ||
			(s.opts.BootstrapAdminEmail == "" && totalUsers == 0)

		var defaultRole sqlc.UserRole
		switch {
		case isBootstrapAdmin:
			defaultRole = sqlc.UserRoleAdmin
		case EmailDomainAllowed(claims.Email, s.opts.AllowedDomains):
			defaultRole = sqlc.UserRoleReader
		default:
			return ErrAccessDenied
		}

		created, err := q.CreateUser(ctx, sqlc.CreateUserParams{
			OrganizationID: orgID,
			Lower:          claims.Email,
			Name:           displayName,
			AvatarUrl:      avatarPtr,
			LastLoginAt:    &now,
		})
		if err != nil {
			return err
		}
		if err := q.UpsertUserIdentity(ctx, sqlc.UpsertUserIdentityParams{
			UserID:          created.ID,
			Provider:        provider,
			ProviderSubject: claims.Subject,
		}); err != nil {
			return err
		}
		if _, err := q.UpsertRoleAssignment(ctx, sqlc.UpsertRoleAssignmentParams{
			OrganizationID: orgID,
			UserID:         created.ID,
			Role:           defaultRole,
			ScopeType:      sqlc.RoleScopeTypeOrganization,
			ScopeID:        orgID,
		}); err != nil {
			return err
		}

		result = created
		return nil
	})
	if err != nil {
		return sqlc.AppUser{}, err
	}
	return result, nil
}

func (s *Service) CreateSession(ctx context.Context, userID uuid.UUID, userAgent string) (string, time.Time, error) {
	rawToken, hash, err := crypto.GenerateSessionToken()
	if err != nil {
		return "", time.Time{}, err
	}
	expiresAt := time.Now().UTC().Add(s.opts.SessionTTL)
	var ua *string
	if strings.TrimSpace(userAgent) != "" {
		v := strings.TrimSpace(userAgent)
		if len(v) > 255 {
			v = v[:255]
		}
		ua = &v
	}
	if _, err := s.store.Queries.CreateUserSession(ctx, sqlc.CreateUserSessionParams{
		UserID:    userID,
		TokenHash: hash,
		ExpiresAt: expiresAt,
		UserAgent: ua,
	}); err != nil {
		return "", time.Time{}, err
	}
	return rawToken, expiresAt, nil
}

func (s *Service) DeleteSession(ctx context.Context, rawToken string) error {
	if rawToken == "" {
		return nil
	}
	return s.store.Queries.DeleteUserSessionByHash(ctx, crypto.HashToken(rawToken))
}

// AuthenticateSession validates a session cookie and slides its expiry, so
// SessionTTL acts as an idle timeout. renewedUntil is non-zero when the
// expiry moved and the caller should reissue the cookie.
func (s *Service) AuthenticateSession(ctx context.Context, rawToken string) (p Principal, renewedUntil time.Time, err error) {
	if rawToken == "" {
		return Principal{}, time.Time{}, ErrInvalidToken
	}
	row, err := s.store.Queries.GetValidUserSessionByHash(ctx, crypto.HashToken(rawToken))
	if errors.Is(err, pgx.ErrNoRows) {
		return Principal{}, time.Time{}, ErrInvalidToken
	}
	if err != nil {
		return Principal{}, time.Time{}, err
	}

	if next, ok := s.renewedExpiry(row.SessionCreatedAt, row.ExpiresAt, time.Now().UTC()); ok {
		if err := s.store.Queries.RenewUserSession(ctx, sqlc.RenewUserSessionParams{ID: row.SessionID, ExpiresAt: next}); err == nil {
			renewedUntil = next
		}
	} else {
		_ = s.store.Queries.TouchUserSession(ctx, row.SessionID)
	}

	roles, err := s.store.Queries.ListRoleAssignmentsByUser(ctx, row.UserID)
	if err != nil {
		return Principal{}, time.Time{}, err
	}
	return Principal{
		User: sqlc.AppUser{
			ID:             row.UserID,
			OrganizationID: row.OrganizationID,
			Email:          row.Email,
			Name:           row.Name,
			AvatarUrl:      row.AvatarUrl,
			CreatedAt:      row.CreatedAt,
			LastLoginAt:    row.LastLoginAt,
		},
		Roles:      roles,
		AuthMethod: "session",
	}, renewedUntil, nil
}

// renewedExpiry returns the session's new expiry when it should move. Renewal
// is throttled to at most once an hour, so active sessions don't rewrite the
// cookie on every request.
func (s *Service) renewedExpiry(createdAt, expiresAt, now time.Time) (time.Time, bool) {
	ttl := s.opts.SessionTTL
	next := now.Add(ttl)
	if limit := createdAt.Add(max(MaxSessionLifetime, ttl)); next.After(limit) {
		next = limit
	}
	if next.Sub(expiresAt) < min(time.Hour, ttl/2) {
		return time.Time{}, false
	}
	return next, true
}

func (s *Service) AuthenticateAPIToken(ctx context.Context, rawToken string) (Principal, error) {
	if !strings.HasPrefix(rawToken, "wdn_u_") {
		return Principal{}, ErrInvalidToken
	}
	row, err := s.store.Queries.GetActiveUserAPITokenByHash(ctx, crypto.HashToken(rawToken))
	if errors.Is(err, pgx.ErrNoRows) {
		return Principal{}, ErrInvalidToken
	}
	if err != nil {
		return Principal{}, err
	}
	_ = s.store.Queries.TouchUserAPIToken(ctx, row.TokenID)

	roles, err := s.store.Queries.ListRoleAssignmentsByUser(ctx, row.UserID)
	if err != nil {
		return Principal{}, err
	}
	scopes := row.Scopes
	if scopes == nil {
		scopes = []string{ScopeRead}
	}
	return Principal{
		User: sqlc.AppUser{
			ID:             row.UserID,
			OrganizationID: row.OrganizationID,
			Email:          row.Email,
			Name:           row.Name,
			AvatarUrl:      row.AvatarUrl,
			CreatedAt:      row.CreatedAt,
			LastLoginAt:    row.LastLoginAt,
		},
		Roles:       roles,
		AuthMethod:  "api_token",
		TokenScopes: scopes,
	}, nil
}
