package auth

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"warden/api/internal/store/sqlc"
)

func TestPrincipalRoleHierarchy(t *testing.T) {
	orgID := uuid.New()
	groupA := uuid.New()
	groupB := uuid.New()
	projA1 := uuid.New()
	projB1 := uuid.New()

	p := Principal{
		Roles: []sqlc.RoleAssignment{
			{Role: sqlc.UserRoleReader, ScopeType: sqlc.RoleScopeTypeGroup, ScopeID: groupA},
			{Role: sqlc.UserRoleMaintainer, ScopeType: sqlc.RoleScopeTypeProject, ScopeID: projA1},
		},
	}

	if p.IsAdmin() {
		t.Fatal("expected non-admin")
	}
	if !p.IsMaintainerSomewhere() {
		t.Fatal("expected maintainer somewhere")
	}
	if role, ok := p.RoleInProject(orgID, groupA, projA1); !ok || role != sqlc.UserRoleMaintainer {
		t.Fatalf("expected maintainer on projA1, got %q (%v)", role, ok)
	}
	if role, ok := p.RoleInProject(orgID, groupA, uuid.New()); !ok || role != sqlc.UserRoleReader {
		t.Fatalf("expected reader on other project in groupA, got %q (%v)", role, ok)
	}
	if _, ok := p.RoleInProject(orgID, groupB, projB1); ok {
		t.Fatal("expected no access on groupB/projB1")
	}
}

func TestPrincipalAdminOrgIsolation(t *testing.T) {
	orgA := uuid.New()
	orgB := uuid.New()

	adminOfA := Principal{
		User: sqlc.AppUser{ID: uuid.New(), OrganizationID: orgA},
		Roles: []sqlc.RoleAssignment{
			{OrganizationID: orgA, Role: sqlc.UserRoleAdmin, ScopeType: sqlc.RoleScopeTypeOrganization, ScopeID: orgA},
		},
	}
	if !adminOfA.IsAdmin() || !adminOfA.IsAdminInOrg(orgA) {
		t.Fatal("expected adminOfA to be admin in orgA")
	}
	if adminOfA.IsAdminInOrg(orgB) {
		t.Fatal("expected adminOfA NOT to be admin in orgB")
	}

	mismatched := Principal{
		User: sqlc.AppUser{ID: uuid.New(), OrganizationID: orgB},
		Roles: []sqlc.RoleAssignment{
			{OrganizationID: orgA, Role: sqlc.UserRoleAdmin, ScopeType: sqlc.RoleScopeTypeOrganization, ScopeID: orgA},
		},
	}
	if mismatched.IsAdmin() {
		t.Fatal("expected user in orgB with only orgA admin role not to pass IsAdmin()")
	}
}

func TestEmailDomainAllowed(t *testing.T) {
	domains := []string{"acme.com", "sub.corp.io"}
	if !EmailDomainAllowed("Alice@ACME.com", domains) {
		t.Fatal("expected acme.com to be allowed")
	}
	if EmailDomainAllowed("bob@gmail.com", domains) {
		t.Fatal("expected gmail.com to be rejected")
	}
	if EmailDomainAllowed("bob@acme.com", nil) {
		t.Fatal("expected empty allowlist to reject all")
	}
}

func TestTokenScopes(t *testing.T) {
	readOnly := Principal{AuthMethod: "api_token", TokenScopes: []string{ScopeRead}}
	if readOnly.CanWriteToken() {
		t.Fatal("read-only token should not allow write")
	}
	readWrite := Principal{AuthMethod: "api_token", TokenScopes: []string{ScopeRead, ScopeWrite}}
	if !readWrite.CanWriteToken() {
		t.Fatal("read+write token should allow write")
	}
	session := Principal{AuthMethod: "session"}
	if !session.CanWriteToken() {
		t.Fatal("session auth should allow write")
	}
}

func TestRenewedExpiry(t *testing.T) {
	ttl := 7 * 24 * time.Hour
	svc := NewService(nil, Options{SessionTTL: ttl})
	now := time.Date(2026, 12, 17, 2, 0, 0, 0, time.UTC)

	cases := []struct {
		name      string
		createdAt time.Time
		expiresAt time.Time
		want      time.Time
		renew     bool
	}{
		{"near expiry slides a full TTL", now.Add(-7 * 24 * time.Hour), now.Add(10 * time.Minute), now.Add(ttl), true},
		{"renewed within the last hour is left alone", now.Add(-time.Hour), now.Add(ttl - 30*time.Minute), time.Time{}, false},
		{"capped at the max lifetime", now.Add(-28 * 24 * time.Hour), now.Add(time.Hour), now.Add(-28 * 24 * time.Hour).Add(MaxSessionLifetime), true},
		{"at the max lifetime it is not extended", now.Add(-MaxSessionLifetime + time.Hour), now.Add(time.Hour), time.Time{}, false},
	}
	for _, tc := range cases {
		got, ok := svc.renewedExpiry(tc.createdAt, tc.expiresAt, now)
		if ok != tc.renew || !got.Equal(tc.want) {
			t.Errorf("%s: got (%v, %v), want (%v, %v)", tc.name, got, ok, tc.want, tc.renew)
		}
	}
}
