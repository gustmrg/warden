package pull

import (
	"context"
	"encoding/base64"
	"errors"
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

func TestGithubRepoName(t *testing.T) {
	for url, want := range map[string]string{
		"https://github.com/org/repo":     "repo",
		"https://github.com/org/repo.git": "repo",
	} {
		if got, ok := githubRepoName(url); !ok || got != want {
			t.Fatalf("githubRepoName(%q) = (%q, %v), want (%q, true)", url, got, ok, want)
		}
	}
	for _, url := range []string{"https://gitlab.com/org/repo", "https://github.com/org", "https://github.com/org/repo/tree/main"} {
		if _, ok := githubRepoName(url); ok {
			t.Fatalf("expected githubRepoName(%q) to be rejected", url)
		}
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
	if NewService(nil, nil, nil, nil, "").HasDefaultToken() {
		t.Fatal("expected HasDefaultToken=false when empty")
	}
	if !NewService(nil, nil, nil, nil, "ghp_123").HasDefaultToken() {
		t.Fatal("expected HasDefaultToken=true when set")
	}
}

func TestFormatPullError(t *testing.T) {
	authRaw := "fatal: could not read Username for 'https://github.com': terminal prompts disabled"

	noTok := formatPullError(authRaw, false)
	if !strings.Contains(noTok, "Attach a GitHub credential") {
		t.Fatalf("expected credential hint when no token, got %q", noTok)
	}

	withTok := formatPullError(authRaw, true)
	if !strings.Contains(withTok, "configured Git credential") {
		t.Fatalf("expected token permission hint when token set, got %q", withTok)
	}

	other := formatPullError("  remote: internal server error  ", false)
	if other != "remote: internal server error" {
		t.Fatalf("expected trimmed error for non-auth failure, got %q", other)
	}

	long := strings.Repeat("a", 600)
	if got := formatPullError(long, false); len(got) != 500 {
		t.Fatalf("expected truncation to 500 chars, got %d", len(got))
	}
}

func TestCheckRepoAccess(t *testing.T) {
	str := func(s string) *string { return &s }

	var gotURL, gotToken string
	svc := NewService(nil, nil, nil, nil, "ghp_default")
	svc.HeadResolver = func(_ context.Context, repoURL, token string) (string, error) {
		gotURL = repoURL
		gotToken = token
		return "abc1234", nil
	}

	if err := svc.CheckRepoAccess(context.Background(), str("org/repo"), nil); err != nil {
		t.Fatalf("expected access check to succeed, got %v", err)
	}
	if gotURL != "https://github.com/org/repo" || gotToken != "ghp_default" {
		t.Fatalf("unexpected resolver args: url=%q token=%q", gotURL, gotToken)
	}

	// Auth failure without token produces actionable message.
	svcNoTok := NewService(nil, nil, nil, nil, "")
	svcNoTok.HeadResolver = func(context.Context, string, string) (string, error) {
		return "", errors.New("fatal: could not read Username for 'https://github.com': terminal prompts disabled")
	}
	err := svcNoTok.CheckRepoAccess(context.Background(), str("org/private-repo"), nil)
	if err == nil || !strings.Contains(err.Error(), "Attach a GitHub credential") {
		t.Fatalf("expected auth error without token, got %v", err)
	}

	// Auth failure with token produces credential permissions message.
	svc.HeadResolver = func(context.Context, string, string) (string, error) {
		return "", errors.New("remote: Repository not found.")
	}
	err = svc.CheckRepoAccess(context.Background(), str("org/private-repo"), nil)
	if err == nil || !strings.Contains(err.Error(), "configured Git credential") {
		t.Fatalf("expected credential permission error, got %v", err)
	}

	// Invalid repo ref fails before invoking resolver.
	called := false
	svc.HeadResolver = func(context.Context, string, string) (string, error) {
		called = true
		return "", nil
	}
	if err := svc.CheckRepoAccess(context.Background(), str("not-a-repo"), nil); err == nil {
		t.Fatal("expected error for invalid repoRef")
	}
	if called {
		t.Fatal("expected HeadResolver not to be called for invalid repoRef")
	}
}
