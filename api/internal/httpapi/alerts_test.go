package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"warden/api/internal/alerts"
	"warden/api/internal/auth"
	"warden/api/internal/crypto"
	"warden/api/internal/store"
	"warden/api/internal/store/sqlc"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAlertUpdateHTTPAPIWithPostgres(t *testing.T) {
	adminURL := os.Getenv("TEST_POSTGRES_URL")
	if adminURL == "" {
		t.Skip("set TEST_POSTGRES_URL to a PostgreSQL instance allowing CREATE DATABASE")
	}
	ctx := context.Background()
	adminConn, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		t.Fatalf("connect admin postgres: %v", err)
	}
	defer adminConn.Close(ctx)

	dbName := "warden_alerts_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := adminConn.Exec(ctx, "CREATE DATABASE "+dbName); err != nil {
		t.Fatalf("create db: %v", err)
	}
	t.Cleanup(func() {
		_, _ = adminConn.Exec(context.Background(), fmt.Sprintf("DROP DATABASE IF EXISTS %s WITH (FORCE)", dbName))
	})
	u, err := url.Parse(adminURL)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + dbName
	st, err := store.Open(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := store.Migrate(ctx, st.Pool); err != nil {
		t.Fatal(err)
	}

	var (
		discordMu    sync.Mutex
		discordCalls []string
	)
	discordClient := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		discordMu.Lock()
		discordCalls = append(discordCalls, r.URL.Host+r.URL.Path)
		discordMu.Unlock()
		status := http.StatusOK
		if strings.Contains(r.URL.Path, "/webhooks/404/") {
			status = http.StatusNotFound
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("{}")), Header: http.Header{}, Request: r}, nil
	})}

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	secrets := crypto.NewSecretBox(key)
	alertSvc := alerts.NewService(st, secrets, "https://warden.local", alerts.NewDiscordProvider(discordClient), nil)
	authSvc := auth.NewService(st, auth.Options{DevLogin: true, SessionTTL: time.Hour, AllowedDomains: []string{"example.com"}})
	ts := httptest.NewServer(NewServer(st, secrets, authSvc, nil, nil, nil, alertSvc, nil, nil, "", "", nil).Handler())
	t.Cleanup(ts.Close)
	noKeyTS := httptest.NewServer(NewServer(st, crypto.NewSecretBox(nil), authSvc, nil, nil, nil, alertSvc, nil, nil, "", "", nil).Handler())
	t.Cleanup(noKeyTS.Close)

	login := func(email string) []*http.Cookie {
		t.Helper()
		resp, err := http.Post(ts.URL+"/api/v1/auth/dev/login", "application/json", strings.NewReader(fmt.Sprintf(`{"email":%q}`, email)))
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("dev login %s failed: err=%v resp=%v", email, err, resp)
		}
		defer resp.Body.Close()
		return resp.Cookies()
	}
	// call sends the request and decodes a JSON body into out (when non-nil).
	call := func(base string, cookies []*http.Cookie, method, path, body string, out any) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if out != nil && resp.StatusCode < 300 {
			if err := json.Unmarshal(raw, out); err != nil {
				t.Fatalf("%s %s: decode %q: %v", method, path, raw, err)
			}
		}
		return resp.StatusCode, string(raw)
	}
	do := func(cookies []*http.Cookie, method, path, body string, out any) (int, string) {
		t.Helper()
		return call(ts.URL, cookies, method, path, body, out)
	}
	expect := func(want int, got int, body, label string) {
		t.Helper()
		if got != want {
			t.Fatalf("%s: status = %d, want %d (body %s)", label, got, want, body)
		}
	}

	adminCookies := login("admin@example.com")
	maintainerCookies := login("maintainer@example.com")
	readerCookies := login("reader@example.com")

	tenant, err := st.EnsureDefaultTenant(ctx)
	if err != nil {
		t.Fatal(err)
	}
	newProject := func(name string) uuid.UUID {
		p, err := st.Queries.CreateProject(ctx, sqlc.CreateProjectParams{
			OrganizationID: tenant.Organization.ID, GroupID: tenant.Group.ID, Name: name,
			ScanIntervalHours: 24, PrivatePackagePatterns: []string{}, CollectionMode: sqlc.CollectionModePush,
		})
		if err != nil {
			t.Fatal(err)
		}
		return p.ID
	}
	projectA, projectB := newProject("api"), newProject("worker")

	// The maintainer only maintains project A.
	if _, err := st.Pool.Exec(ctx, `
		INSERT INTO role_assignment (organization_id, user_id, role, scope_type, scope_id)
		SELECT $1, id, 'maintainer', 'project', $2 FROM app_user WHERE email = 'maintainer@example.com'`,
		tenant.Organization.ID, projectA); err != nil {
		t.Fatal(err)
	}

	type channelResp struct {
		Channel struct {
			ID         uuid.UUID `json:"id"`
			Name       string    `json:"name"`
			TargetHint string    `json:"targetHint"`
		} `json:"channel"`
	}
	type ruleResp struct {
		Rule struct {
			ID               uuid.UUID  `json:"id"`
			ProjectID        *uuid.UUID `json:"projectId"`
			ChannelID        uuid.UUID  `json:"channelId"`
			MinSeverity      string     `json:"minSeverity"`
			IncludeKev       bool       `json:"includeKev"`
			IncludeDev       bool       `json:"includeDev"`
			NotifyOnboarding bool       `json:"notifyOnboarding"`
		} `json:"rule"`
	}

	createChannel := func(name, webhook string) channelResp {
		t.Helper()
		var out channelResp
		status, body := do(adminCookies, http.MethodPost, "/api/v1/alert-channels",
			fmt.Sprintf(`{"type":"discord","name":%q,"webhookUrl":%q}`, name, webhook), &out)
		expect(http.StatusCreated, status, body, "create channel")
		return out
	}
	security := createChannel("security", "https://discord.com/api/webhooks/111/tokenAAAA")
	ops := createChannel("ops", "https://discord.com/api/webhooks/222/tokenBBBB")

	createRule := func(projectID *uuid.UUID) ruleResp {
		t.Helper()
		project := "null"
		if projectID != nil {
			project = fmt.Sprintf("%q", projectID.String())
		}
		var out ruleResp
		status, body := do(adminCookies, http.MethodPost, "/api/v1/alert-rules",
			fmt.Sprintf(`{"projectId":%s,"channelId":%q}`, project, security.Channel.ID), &out)
		expect(http.StatusCreated, status, body, "create rule")
		return out
	}
	defaultRule := createRule(nil)
	ruleA := createRule(&projectA)
	ruleB := createRule(&projectB)

	t.Run("update rule authorization", func(t *testing.T) {
		path := "/api/v1/alert-rules/" + ruleA.Rule.ID.String()
		status, body := do(nil, http.MethodPatch, path, `{"minSeverity":"high"}`, nil)
		expect(http.StatusUnauthorized, status, body, "unauthenticated")
		status, body = do(readerCookies, http.MethodPatch, path, `{"minSeverity":"high"}`, nil)
		expect(http.StatusForbidden, status, body, "reader on project rule")
		status, body = do(maintainerCookies, http.MethodPatch, "/api/v1/alert-rules/"+ruleB.Rule.ID.String(), `{"minSeverity":"high"}`, nil)
		expect(http.StatusForbidden, status, body, "maintainer on another project's rule")
		status, body = do(maintainerCookies, http.MethodPatch, "/api/v1/alert-rules/"+defaultRule.Rule.ID.String(), `{"minSeverity":"high"}`, nil)
		expect(http.StatusForbidden, status, body, "maintainer on default rule")
	})

	t.Run("maintainer updates own project rule and scope stays fixed", func(t *testing.T) {
		var out ruleResp
		status, body := do(maintainerCookies, http.MethodPatch, "/api/v1/alert-rules/"+ruleA.Rule.ID.String(),
			fmt.Sprintf(`{"projectId":%q,"channelId":%q,"minSeverity":"high","includeKev":false,"includeDev":true,"notifyOnboarding":false}`, projectB, ops.Channel.ID), &out)
		expect(http.StatusOK, status, body, "maintainer update")
		got := out.Rule
		if got.ID != ruleA.Rule.ID || got.ProjectID == nil || *got.ProjectID != projectA {
			t.Fatalf("rule identity or scope changed: %+v", got)
		}
		if got.ChannelID != ops.Channel.ID || got.MinSeverity != "high" || got.IncludeKev || !got.IncludeDev || got.NotifyOnboarding {
			t.Fatalf("rule fields not updated: %+v", got)
		}

		// Omitted fields keep their current values.
		status, body = do(maintainerCookies, http.MethodPatch, "/api/v1/alert-rules/"+ruleA.Rule.ID.String(), `{"minSeverity":"low"}`, &out)
		expect(http.StatusOK, status, body, "partial update")
		if out.Rule.MinSeverity != "low" || out.Rule.ChannelID != ops.Channel.ID || !out.Rule.IncludeDev {
			t.Fatalf("partial update changed other fields: %+v", out.Rule)
		}
	})

	t.Run("admin updates default rule", func(t *testing.T) {
		var out ruleResp
		status, body := do(adminCookies, http.MethodPatch, "/api/v1/alert-rules/"+defaultRule.Rule.ID.String(), `{"minSeverity":"medium"}`, &out)
		expect(http.StatusOK, status, body, "admin default update")
		if out.Rule.ProjectID != nil || out.Rule.MinSeverity != "medium" {
			t.Fatalf("unexpected default rule: %+v", out.Rule)
		}
	})

	t.Run("update rule validation", func(t *testing.T) {
		path := "/api/v1/alert-rules/" + ruleA.Rule.ID.String()
		status, body := do(adminCookies, http.MethodPatch, path, `{"minSeverity":"none"}`, nil)
		expect(http.StatusBadRequest, status, body, "invalid severity")
		status, body = do(adminCookies, http.MethodPatch, path, fmt.Sprintf(`{"channelId":%q}`, uuid.New()), nil)
		expect(http.StatusBadRequest, status, body, "unknown channel")
		status, body = do(adminCookies, http.MethodPatch, path, `{"channelId":"nope"}`, nil)
		expect(http.StatusBadRequest, status, body, "malformed channel id")
		status, body = do(adminCookies, http.MethodPatch, "/api/v1/alert-rules/"+uuid.NewString(), `{"minSeverity":"high"}`, nil)
		expect(http.StatusNotFound, status, body, "missing rule")
		status, body = do(adminCookies, http.MethodPatch, "/api/v1/alert-rules/not-a-uuid", `{"minSeverity":"high"}`, nil)
		expect(http.StatusNotFound, status, body, "malformed rule id")
	})

	storedChannel := func(id uuid.UUID) sqlc.NotificationChannel {
		t.Helper()
		ch, err := st.Queries.GetAlertChannelByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return ch
	}

	t.Run("update channel authorization", func(t *testing.T) {
		path := "/api/v1/alert-channels/" + security.Channel.ID.String()
		status, body := do(maintainerCookies, http.MethodPatch, path, `{"name":"renamed"}`, nil)
		expect(http.StatusForbidden, status, body, "maintainer")
		status, body = do(readerCookies, http.MethodPatch, path, `{"name":"renamed"}`, nil)
		expect(http.StatusForbidden, status, body, "reader")
		status, body = do(adminCookies, http.MethodPatch, "/api/v1/alert-channels/"+uuid.NewString(), `{"name":"renamed"}`, nil)
		expect(http.StatusNotFound, status, body, "missing channel")
	})

	t.Run("rename keeps the webhook", func(t *testing.T) {
		before := storedChannel(security.Channel.ID)
		var out channelResp
		status, body := do(adminCookies, http.MethodPatch, "/api/v1/alert-channels/"+security.Channel.ID.String(), `{"name":"  sec-alerts  "}`, &out)
		expect(http.StatusOK, status, body, "rename")
		after := storedChannel(security.Channel.ID)
		if out.Channel.Name != "sec-alerts" || after.Name != "sec-alerts" {
			t.Fatalf("name not updated: response %q, stored %q", out.Channel.Name, after.Name)
		}
		if after.WebhookUrlEncrypted != before.WebhookUrlEncrypted || after.TargetHint != before.TargetHint {
			t.Fatal("rename must not change the stored webhook")
		}
	})

	t.Run("update channel validation", func(t *testing.T) {
		path := "/api/v1/alert-channels/" + security.Channel.ID.String()
		cases := []struct{ label, body string }{
			{"blank name", `{"name":"   "}`},
			{"long name", fmt.Sprintf(`{"name":%q}`, strings.Repeat("x", 81))},
			{"blank webhook", `{"webhookUrl":"  "}`},
			{"non-Discord webhook", `{"webhookUrl":"https://example.com/api/webhooks/1/abc"}`},
			{"webhook rejected by Discord", `{"webhookUrl":"https://discord.com/api/webhooks/404/gone"}`},
		}
		for _, c := range cases {
			status, body := do(adminCookies, http.MethodPatch, path, c.body, nil)
			expect(http.StatusBadRequest, status, body, c.label)
		}
		status, body := call(noKeyTS.URL, adminCookies, http.MethodPatch, path, `{"webhookUrl":"https://discord.com/api/webhooks/333/tokenCCCC"}`, nil)
		expect(http.StatusServiceUnavailable, status, body, "rotation without ENCRYPTION_KEY")
		if !strings.Contains(body, "ENCRYPTION_KEY is not configured on the server") {
			t.Fatalf("unexpected missing-key error: %s", body)
		}
	})

	t.Run("rotate webhook", func(t *testing.T) {
		discordMu.Lock()
		discordCalls = nil
		discordMu.Unlock()

		var out channelResp
		status, body := do(adminCookies, http.MethodPatch, "/api/v1/alert-channels/"+security.Channel.ID.String(),
			`{"name":"sec-alerts","webhookUrl":"https://discordapp.com/api/webhooks/999/rotatedTokenZZ9Z"}`, &out)
		expect(http.StatusOK, status, body, "rotate")
		if strings.Contains(body, "rotatedToken") {
			t.Fatalf("response leaks the webhook token: %s", body)
		}
		wantHint := "webhook 999 · token ••••ZZ9Z"
		after := storedChannel(security.Channel.ID)
		if out.Channel.TargetHint != wantHint || after.TargetHint != wantHint {
			t.Fatalf("target hint = %q (stored %q), want %q", out.Channel.TargetHint, after.TargetHint, wantHint)
		}
		if strings.Contains(after.WebhookUrlEncrypted, "rotatedToken") {
			t.Fatal("webhook stored in plain text")
		}
		plain, err := secrets.Decrypt(after.WebhookUrlEncrypted)
		if err != nil || plain != "https://discord.com/api/webhooks/999/rotatedTokenZZ9Z" {
			t.Fatalf("decrypted webhook = %q, %v", plain, err)
		}

		discordMu.Lock()
		defer discordMu.Unlock()
		if len(discordCalls) != 1 || discordCalls[0] != "discord.com/api/webhooks/999/rotatedTokenZZ9Z" {
			t.Fatalf("expected one verification call to the canonical webhook, got %v", discordCalls)
		}
	})

	t.Run("delete rule authorization", func(t *testing.T) {
		rulePath := func(id uuid.UUID) string { return "/api/v1/alert-rules/" + id.String() }
		status, body := do(readerCookies, http.MethodDelete, rulePath(ruleA.Rule.ID), "", nil)
		expect(http.StatusForbidden, status, body, "reader on project rule")
		status, body = do(maintainerCookies, http.MethodDelete, rulePath(ruleB.Rule.ID), "", nil)
		expect(http.StatusForbidden, status, body, "maintainer on another project's rule")
		status, body = do(maintainerCookies, http.MethodDelete, rulePath(defaultRule.Rule.ID), "", nil)
		expect(http.StatusForbidden, status, body, "maintainer on default rule")
		for _, id := range []uuid.UUID{ruleB.Rule.ID, defaultRule.Rule.ID} {
			if _, err := st.Queries.GetAlertRuleByIDAndOrg(ctx, sqlc.GetAlertRuleByIDAndOrgParams{ID: id, OrganizationID: tenant.Organization.ID}); err != nil {
				t.Fatalf("rule %s was deleted by a forbidden request: %v", id, err)
			}
		}

		status, body = do(maintainerCookies, http.MethodDelete, rulePath(ruleA.Rule.ID), "", nil)
		expect(http.StatusOK, status, body, "maintainer on own project rule")
		status, body = do(adminCookies, http.MethodDelete, rulePath(defaultRule.Rule.ID), "", nil)
		expect(http.StatusOK, status, body, "admin on default rule")
		status, body = do(adminCookies, http.MethodDelete, rulePath(uuid.New()), "", nil)
		expect(http.StatusNotFound, status, body, "missing rule")
	})
}
