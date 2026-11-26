package pull

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestResolveRepoURL(t *testing.T) {
	str := func(s string) *string { return &s }

	if got, ok := ResolveRepoURL(str("org/repo")); !ok || got != "https://github.com/org/repo" {
		t.Fatalf("got (%q, %v)", got, ok)
	}
	if got, ok := ResolveRepoURL(str("https://gitlab.com/org/repo.git")); !ok || got != "https://gitlab.com/org/repo.git" {
		t.Fatalf("got (%q, %v)", got, ok)
	}
	if _, ok := ResolveRepoURL(str("http://insecure.example/repo")); ok {
		t.Fatal("expected http URL to be rejected")
	}
	if _, ok := ResolveRepoURL(nil); ok {
		t.Fatal("expected nil to be rejected")
	}
}

func TestGithubTokenForURL(t *testing.T) {
	if got := githubTokenForURL("https://github.com/org/repo", "tok"); got != "tok" {
		t.Fatalf("expected token for github.com, got %q", got)
	}
	if got := githubTokenForURL("https://gitlab.com/org/repo", "tok"); got != "" {
		t.Fatalf("expected empty token for non-github host, got %q", got)
	}
}

func TestSanitizeToken(t *testing.T) {
	token := "github_pat_11ABCDEFG_secretvalue999"
	basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
	raw := "fatal: could not read from https://x-access-token:" + token + "@github.com/org/repo header=" + basic

	got := sanitizeToken(raw, token)
	if strings.Contains(got, token) {
		t.Fatalf("raw token leaked in sanitized output: %q", got)
	}
	if strings.Contains(got, basic) {
		t.Fatalf("basic auth token leaked in sanitized output: %q", got)
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] placeholder, got %q", got)
	}
	if unchanged := sanitizeToken("plain error", ""); unchanged != "plain error" {
		t.Fatalf("expected unchanged message when token empty, got %q", unchanged)
	}
}

func TestHasDefaultToken(t *testing.T) {
	if NewService(nil, nil, nil, "").HasDefaultToken() {
		t.Fatal("expected HasDefaultToken=false when empty")
	}
	if !NewService(nil, nil, nil, "ghp_123").HasDefaultToken() {
		t.Fatal("expected HasDefaultToken=true when set")
	}
}
