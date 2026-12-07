// Package githubapp authenticates as a GitHub App and mints short-lived installation tokens.
package githubapp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const DefaultBaseURL = "https://api.github.com"

var (
	// ReadContents limits a token to cloning and reading the repository (pull mode).
	ReadContents = map[string]string{"contents": "read"}
	// WriteContentsAndPullRequests lets a token push a branch and open a pull request (remediation).
	WriteContentsAndPullRequests = map[string]string{"contents": "write", "pull_requests": "write"}
)

type Credentials struct {
	AppID          int64
	InstallationID int64
	PrivateKeyPEM  string
}

// Bot is the GitHub user that represents the App in commits and pull requests.
type Bot struct {
	Login  string
	UserID int64
}

// CommitEmail is the noreply address GitHub links to the App's bot account.
func (b Bot) CommitEmail() string {
	return fmt.Sprintf("%d+%s@users.noreply.github.com", b.UserID, b.Login)
}

type Installation struct {
	Bot Bot
	// CanWrite is true when the installation grants contents and pull requests write access.
	CanWrite bool
}

type Token struct {
	Value     string
	ExpiresAt time.Time
}

type TokenOptions struct {
	// Repository is the repository name (without owner) the token is limited to.
	Repository  string
	Permissions map[string]string
}

type Client struct {
	HTTPClient *http.Client
	BaseURL    string
	Now        func() time.Time
}

func NewClient(httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &Client{HTTPClient: httpClient, BaseURL: DefaultBaseURL}
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) baseURL() string {
	if b := strings.TrimRight(c.BaseURL, "/"); b != "" {
		return b
	}
	return DefaultBaseURL
}

// ParsePrivateKey accepts the PKCS#1 PEM GitHub generates, or a PKCS#8 conversion of it.
func ParsePrivateKey(pemText string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(pemText)))
	if block == nil {
		return nil, errors.New("private key is not a PEM block")
	}
	switch block.Type {
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		rsaKey, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("private key is not an RSA key")
		}
		return rsaKey, nil
	default:
		return nil, fmt.Errorf("unsupported PEM block %q", block.Type)
	}
}

func (c *Client) appJWT(creds Credentials) (string, error) {
	key, err := ParsePrivateKey(creds.PrivateKeyPEM)
	if err != nil {
		return "", err
	}
	now := c.now()
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	// iat is backdated to tolerate clock drift; GitHub rejects exp more than 10 minutes ahead.
	claims, _ := json.Marshal(map[string]int64{
		"iat": now.Add(-60 * time.Second).Unix(),
		"exp": now.Add(9 * time.Minute).Unix(),
		"iss": creds.AppID,
	})
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (c *Client) do(ctx context.Context, method, path, bearer string, body any, wantStatus int, out any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL()+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "warden")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	client := c.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("GitHub API request %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != wantStatus {
		detail := strings.TrimSpace(string(raw))
		var ghErr struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(raw, &ghErr) == nil && ghErr.Message != "" {
			detail = ghErr.Message
		}
		return fmt.Errorf("GitHub API returned %d for %s %s: %s", resp.StatusCode, method, path, detail)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode GitHub API response for %s: %w", path, err)
		}
	}
	return nil
}

// Inspect checks that the credentials work and returns the App's bot identity and access level.
func (c *Client) Inspect(ctx context.Context, creds Credentials) (Installation, error) {
	jwt, err := c.appJWT(creds)
	if err != nil {
		return Installation{}, fmt.Errorf("invalid GitHub App private key: %w", err)
	}

	var app struct {
		Slug string `json:"slug"`
	}
	if err := c.do(ctx, http.MethodGet, "/app", jwt, nil, http.StatusOK, &app); err != nil {
		return Installation{}, err
	}
	if app.Slug == "" {
		return Installation{}, errors.New("GitHub App response has no slug")
	}

	var inst struct {
		Permissions map[string]string `json:"permissions"`
		SuspendedAt *string           `json:"suspended_at"`
	}
	if err := c.do(ctx, http.MethodGet, fmt.Sprintf("/app/installations/%d", creds.InstallationID), jwt, nil, http.StatusOK, &inst); err != nil {
		return Installation{}, err
	}
	if inst.SuspendedAt != nil {
		return Installation{}, errors.New("GitHub App installation is suspended")
	}
	contents := inst.Permissions["contents"]
	if contents != "read" && contents != "write" {
		return Installation{}, errors.New("GitHub App installation has no Contents permission")
	}

	tok, err := c.InstallationToken(ctx, creds, TokenOptions{})
	if err != nil {
		return Installation{}, err
	}
	login := app.Slug + "[bot]"
	var user struct {
		ID int64 `json:"id"`
	}
	if err := c.do(ctx, http.MethodGet, "/users/"+url.PathEscape(login), tok.Value, nil, http.StatusOK, &user); err != nil {
		return Installation{}, err
	}
	if user.ID == 0 {
		return Installation{}, fmt.Errorf("GitHub user %s has no id", login)
	}

	return Installation{
		Bot:      Bot{Login: login, UserID: user.ID},
		CanWrite: contents == "write" && inst.Permissions["pull_requests"] == "write",
	}, nil
}

// InstallationToken mints a token that expires after one hour.
func (c *Client) InstallationToken(ctx context.Context, creds Credentials, opts TokenOptions) (Token, error) {
	jwt, err := c.appJWT(creds)
	if err != nil {
		return Token{}, fmt.Errorf("invalid GitHub App private key: %w", err)
	}
	body := map[string]any{}
	if opts.Repository != "" {
		body["repositories"] = []string{opts.Repository}
	}
	if len(opts.Permissions) > 0 {
		body["permissions"] = opts.Permissions
	}
	var out struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	path := fmt.Sprintf("/app/installations/%d/access_tokens", creds.InstallationID)
	if err := c.do(ctx, http.MethodPost, path, jwt, body, http.StatusCreated, &out); err != nil {
		return Token{}, err
	}
	if out.Token == "" {
		return Token{}, errors.New("GitHub installation token response has no token")
	}
	return Token{Value: out.Token, ExpiresAt: out.ExpiresAt}, nil
}
