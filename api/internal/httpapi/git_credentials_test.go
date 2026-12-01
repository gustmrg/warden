package httpapi

import (
	"testing"

	"warden/api/internal/store/sqlc"
)

func TestMaskGitToken(t *testing.T) {
	if got := maskGitToken("github_pat_11ABCDEFG_xyz1234"); got != "gith••••1234" {
		t.Fatalf("unexpected mask: %q", got)
	}
	if got := maskGitToken("short"); got != "••••" {
		t.Fatalf("unexpected short mask: %q", got)
	}
}

func TestValidateGitToken(t *testing.T) {
	if !validateGitToken("ghp_1234567890abcdef") {
		t.Fatal("expected valid token")
	}
	if validateGitToken("") {
		t.Fatal("expected empty token to be invalid")
	}
	if validateGitToken("ghp_abc def") {
		t.Fatal("expected token with spaces to be invalid")
	}
	if validateGitToken("ghp_abc\ndef") {
		t.Fatal("expected token with newline to be invalid")
	}
}

func TestParseGitAccessScope(t *testing.T) {
	if got, ok := parseGitAccessScope(""); !ok || got != sqlc.GitAccessScopeRead {
		t.Fatalf("empty scope: got (%q, %v), want (read, true)", got, ok)
	}
	if got, ok := parseGitAccessScope("read"); !ok || got != sqlc.GitAccessScopeRead {
		t.Fatalf("read scope: got (%q, %v), want (read, true)", got, ok)
	}
	if got, ok := parseGitAccessScope("read_write"); !ok || got != sqlc.GitAccessScopeReadWrite {
		t.Fatalf("read_write scope: got (%q, %v), want (read_write, true)", got, ok)
	}
	if _, ok := parseGitAccessScope("admin"); ok {
		t.Fatal("expected unknown access scope to be rejected")
	}
}
