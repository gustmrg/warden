package worker

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGitHubPRCreatorCreatePR(t *testing.T) {
	var gotAuth, gotPath string
	var gotBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"html_url":"https://github.com/acme/api/pull/77","number":77}`))
	}))
	defer srv.Close()

	creator := &GitHubPRCreator{
		HTTPClient: srv.Client(),
		BaseURL:    srv.URL,
	}

	res, err := creator.CreatePR(context.Background(), CreatePRInput{
		Owner: "acme",
		Repo:  "api",
		Token: "github_pat_secret1234",
		Title: "fix(deps): remediate vulnerability in lodash",
		Head:  "warden/fix-lodash-12345678",
		Base:  "main",
		Body:  "Automated fix",
		Draft: true,
	})
	if err != nil {
		t.Fatalf("CreatePR failed: %v", err)
	}
	if gotPath != "/repos/acme/api/pulls" {
		t.Fatalf("unexpected path: %q", gotPath)
	}
	if gotAuth != "Bearer github_pat_secret1234" {
		t.Fatalf("unexpected auth header: %q", gotAuth)
	}
	if gotBody["draft"] != true || gotBody["head"] != "warden/fix-lodash-12345678" || gotBody["base"] != "main" {
		t.Fatalf("unexpected request body: %+v", gotBody)
	}
	if res.URL != "https://github.com/acme/api/pull/77" || res.Number != 77 {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestGitHubPRCreatorRedactsTokenOnError(t *testing.T) {
	token := "github_pat_super_secret_token_9999"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"message":"Validation Failed","errors":[{"message":"failed with ` + token + `"}]}`))
	}))
	defer srv.Close()

	creator := &GitHubPRCreator{HTTPClient: srv.Client(), BaseURL: srv.URL}
	_, err := creator.CreatePR(context.Background(), CreatePRInput{
		Owner: "acme",
		Repo:  "api",
		Token: token,
		Title: "fix",
		Head:  "warden/fix-1",
		Base:  "main",
	})
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), token) {
		t.Fatalf("expected token to be redacted in error: %v", err)
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in error: %v", err)
	}
}
