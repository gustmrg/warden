package pull

import "testing"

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
