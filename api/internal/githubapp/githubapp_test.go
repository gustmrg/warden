package githubapp

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testKey(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
}

func TestParsePrivateKey(t *testing.T) {
	key, pkcs1 := testKey(t)
	if _, err := ParsePrivateKey(pkcs1); err != nil {
		t.Fatalf("PKCS#1 key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePrivateKey(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))); err != nil {
		t.Fatalf("PKCS#8 key: %v", err)
	}
	for _, bad := range []string{"", "ghp_not_a_key", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"} {
		if _, err := ParsePrivateKey(bad); err == nil {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
}

// verifyJWT checks the RS256 signature with the public key and returns the claims.
func verifyJWT(t *testing.T, token string, pub *rsa.PublicKey) map[string]int64 {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("expected a JWT with three parts, got %q", token)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("JWT signature does not verify: %v", err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]int64
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func TestInstallationTokenSignsJWTAndScopesToken(t *testing.T) {
	key, keyPEM := testKey(t)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	var gotPath, gotBody string
	var claims map[string]int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.Method + " " + r.URL.Path
		claims = verifyJWT(t, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), &key.PublicKey)
		raw, _ := io.ReadAll(r.Body)
		gotBody = string(raw)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"token":"ghs_abc","expires_at":"2026-12-07T13:00:00Z"}`))
	}))
	defer srv.Close()

	c := &Client{HTTPClient: srv.Client(), BaseURL: srv.URL, Now: func() time.Time { return now }}
	tok, err := c.InstallationToken(context.Background(), Credentials{AppID: 12345, InstallationID: 77, PrivateKeyPEM: keyPEM},
		TokenOptions{Repository: "billing-api", Permissions: WriteContentsAndPullRequests})
	if err != nil {
		t.Fatal(err)
	}

	if gotPath != "POST /app/installations/77/access_tokens" {
		t.Fatalf("unexpected request %q", gotPath)
	}
	if claims["iss"] != 12345 || claims["iat"] != now.Add(-time.Minute).Unix() || claims["exp"] != now.Add(9*time.Minute).Unix() {
		t.Fatalf("unexpected JWT claims: %v", claims)
	}
	if gotBody != `{"permissions":{"contents":"write","pull_requests":"write"},"repositories":["billing-api"]}` {
		t.Fatalf("unexpected token request body: %s", gotBody)
	}
	if tok.Value != "ghs_abc" || !tok.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("unexpected token: %+v", tok)
	}
}

func TestInstallationTokenReportsGitHubError(t *testing.T) {
	_, keyPEM := testKey(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"message":"There is at least one repository that does not exist or is not accessible to the parent installation."}`))
	}))
	defer srv.Close()

	c := &Client{HTTPClient: srv.Client(), BaseURL: srv.URL}
	_, err := c.InstallationToken(context.Background(), Credentials{AppID: 1, InstallationID: 2, PrivateKeyPEM: keyPEM}, TokenOptions{Repository: "other"})
	if err == nil || !strings.Contains(err.Error(), "422") || !strings.Contains(err.Error(), "not accessible to the parent installation") {
		t.Fatalf("expected GitHub's error message, got %v", err)
	}
}

func TestInspect(t *testing.T) {
	_, keyPEM := testKey(t)
	cases := []struct {
		name         string
		installation string
		wantErr      string
		wantWrite    bool
	}{
		{name: "write access", installation: `{"permissions":{"contents":"write","metadata":"read","pull_requests":"write"}}`, wantWrite: true},
		{name: "contents write without pull requests", installation: `{"permissions":{"contents":"write","metadata":"read"}}`},
		{name: "read only", installation: `{"permissions":{"contents":"read","metadata":"read"}}`},
		{name: "no contents", installation: `{"permissions":{"metadata":"read"}}`, wantErr: "no Contents permission"},
		{name: "suspended", installation: `{"permissions":{"contents":"write"},"suspended_at":"2026-12-01T00:00:00Z"}`, wantErr: "suspended"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /app":
					_, _ = w.Write([]byte(`{"slug":"warden-autofix"}`))
				case "GET /app/installations/77":
					_, _ = w.Write([]byte(tc.installation))
				case "POST /app/installations/77/access_tokens":
					w.WriteHeader(http.StatusCreated)
					_, _ = w.Write([]byte(`{"token":"ghs_inspect","expires_at":"2026-12-07T13:00:00Z"}`))
				case "GET /users/warden-autofix[bot]":
					if r.Header.Get("Authorization") != "Bearer ghs_inspect" {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					_, _ = w.Write([]byte(`{"login":"warden-autofix[bot]","id":4242}`))
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()

			c := &Client{HTTPClient: srv.Client(), BaseURL: srv.URL}
			inst, err := c.Inspect(context.Background(), Credentials{AppID: 12345, InstallationID: 77, PrivateKeyPEM: keyPEM})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if inst.Bot.Login != "warden-autofix[bot]" || inst.Bot.UserID != 4242 || inst.CanWrite != tc.wantWrite {
				t.Fatalf("unexpected installation: %+v", inst)
			}
			if got := inst.Bot.CommitEmail(); got != "4242+warden-autofix[bot]@users.noreply.github.com" {
				t.Fatalf("unexpected commit email %q", got)
			}
		})
	}
}
