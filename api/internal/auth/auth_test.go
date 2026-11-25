package auth

import (
	"testing"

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
