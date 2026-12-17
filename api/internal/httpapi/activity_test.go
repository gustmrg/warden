package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"warden/api/internal/auth"
	"warden/api/internal/store"
	"warden/api/internal/store/sqlc"
)

func TestDecodeActivityCursorRejectsGarbage(t *testing.T) {
	for _, raw := range []string{"not-base64!", "e30", encodeActivityCursor(activityCursor{})} {
		if _, err := decodeActivityCursor(raw); err == nil {
			t.Errorf("cursor %q should be rejected", raw)
		}
	}
	want := activityCursor{CreatedAt: time.Date(2026, 1, 2, 3, 4, 5, 6000, time.UTC), ID: uuid.New()}
	got, err := decodeActivityCursor(encodeActivityCursor(want))
	if err != nil || !got.CreatedAt.Equal(want.CreatedAt) || got.ID != want.ID {
		t.Fatalf("round trip = %+v, %v", got, err)
	}
}

type activityResponse struct {
	Events []struct {
		ID      string          `json:"id"`
		Type    string          `json:"type"`
		Details json.RawMessage `json:"details"`
		Project struct {
			ID string `json:"id"`
		} `json:"project"`
		Finding struct {
			CanonicalID string `json:"canonicalId"`
			PackageName string `json:"packageName"`
		} `json:"finding"`
	} `json:"events"`
	NextCursor  *string    `json:"nextCursor"`
	SeenAt      *time.Time `json:"seenAt"`
	UnseenCount int        `json:"unseenCount"`
}

func TestActivityHTTPAPIWithPostgres(t *testing.T) {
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

	dbName := "warden_activity_" + strings.ReplaceAll(uuid.NewString(), "-", "")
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

	authSvc := auth.NewService(st, auth.Options{DevLogin: true, SessionTTL: time.Hour, AllowedDomains: []string{"example.com"}})
	ts := httptest.NewServer(NewServer(st, nil, authSvc, nil, nil, nil, nil, nil, nil, "", "", nil).Handler())
	t.Cleanup(ts.Close)

	login := func(email string) []*http.Cookie {
		t.Helper()
		resp, err := http.Post(ts.URL+"/api/v1/auth/dev/login", "application/json", strings.NewReader(fmt.Sprintf(`{"email":%q}`, email)))
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("dev login %s failed: err=%v resp=%v", email, err, resp)
		}
		defer resp.Body.Close()
		return resp.Cookies()
	}
	do := func(cookies []*http.Cookie, method, path, body string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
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
		return resp
	}
	list := func(cookies []*http.Cookie, query string) activityResponse {
		t.Helper()
		resp := do(cookies, http.MethodGet, "/api/v1/activity"+query, "")
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET activity%s status = %d", query, resp.StatusCode)
		}
		var out activityResponse
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	resp, err := http.Get(ts.URL + "/api/v1/activity")
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated activity: err=%v resp=%v", err, resp)
	}
	resp.Body.Close()

	adminCookies := login("admin@example.com")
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

	// The reader may only see project A.
	if _, err := st.Pool.Exec(ctx, `DELETE FROM role_assignment WHERE user_id = (SELECT id FROM app_user WHERE email = 'reader@example.com')`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, `
		INSERT INTO role_assignment (organization_id, user_id, role, scope_type, scope_id)
		SELECT $1, id, 'reader', 'project', $2 FROM app_user WHERE email = 'reader@example.com'`,
		tenant.Organization.ID, projectA); err != nil {
		t.Fatal(err)
	}

	var advisoryID, pkgID uuid.UUID
	if err := st.Pool.QueryRow(ctx, `INSERT INTO advisory (canonical_id, title, severity, modified_at) VALUES ('CVE-2026-1', 'Prototype pollution', 'high', now()) RETURNING id`).Scan(&advisoryID); err != nil {
		t.Fatal(err)
	}
	if err := st.Pool.QueryRow(ctx, `INSERT INTO package_version (purl, ecosystem, name, version) VALUES ('pkg:npm/lodash@4.17.20', 'npm', 'lodash', '4.17.20') RETURNING id`).Scan(&pkgID); err != nil {
		t.Fatal(err)
	}
	newFinding := func(project uuid.UUID) uuid.UUID {
		var id uuid.UUID
		if err := st.Pool.QueryRow(ctx, `
			INSERT INTO finding (organization_id, project_id, package_key, package_version_id, canonical_advisory_id, advisory_id)
			VALUES ($1, $2, 'npm:lodash', $3, 'CVE-2026-1', $4) RETURNING id`,
			tenant.Organization.ID, project, pkgID, advisoryID).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	findingA, findingB := newFinding(projectA), newFinding(projectB)
	addEvent := func(finding uuid.UUID, eventType string, at time.Time, details string) {
		t.Helper()
		var d any
		if details != "" {
			d = details
		}
		if _, err := st.Pool.Exec(ctx, `
			INSERT INTO finding_event (organization_id, finding_id, event_type, note, details, created_at)
			VALUES ($1, $2, $3, 'note', $4::jsonb, $5)`,
			tenant.Organization.ID, finding, eventType, d, at); err != nil {
			t.Fatal(err)
		}
	}

	now := time.Now().UTC()
	tie := now.Add(-time.Hour)
	addEvent(findingA, "opened", now.Add(-30*24*time.Hour), "") // older than the first-visit window
	addEvent(findingA, "kev_added", tie, "")
	addEvent(findingA, "epss_increased", tie, `{"from":0.05,"to":0.3}`)
	addEvent(findingA, "fix_available", tie, `{"fixedVersion":"4.17.21"}`)
	addEvent(findingA, "triage_accepted", now.Add(-30*time.Minute), "") // not part of the feed
	addEvent(findingB, "kev_added", now.Add(-20*time.Minute), "")

	// Admin sees both projects, newest first, without triage events.
	all := list(adminCookies, "")
	if len(all.Events) != 5 || all.Events[0].Project.ID != projectB.String() {
		t.Fatalf("admin events = %+v", all.Events)
	}
	for _, ev := range all.Events {
		if ev.Type == "triage_accepted" {
			t.Fatal("triage events must not appear in the activity feed")
		}
	}
	if all.Events[0].Finding.CanonicalID != "CVE-2026-1" || all.Events[0].Finding.PackageName != "lodash" {
		t.Fatalf("finding context missing: %+v", all.Events[0].Finding)
	}
	if all.SeenAt != nil || all.UnseenCount != 4 {
		t.Fatalf("first visit: seenAt=%v unseen=%d, want nil and 4", all.SeenAt, all.UnseenCount)
	}

	// Paging through events that share a timestamp neither skips nor repeats any.
	seen := map[string]bool{}
	cursor := ""
	for pages := 0; pages < 10; pages++ {
		page := list(adminCookies, "?limit=2"+cursor)
		for _, ev := range page.Events {
			if seen[ev.ID] {
				t.Fatalf("event %s returned twice", ev.ID)
			}
			seen[ev.ID] = true
		}
		if page.NextCursor == nil {
			break
		}
		cursor = "&cursor=" + url.QueryEscape(*page.NextCursor)
	}
	if len(seen) != 5 {
		t.Fatalf("paged %d events, want 5", len(seen))
	}

	if got := list(adminCookies, "?type=kev_added"); len(got.Events) != 2 {
		t.Fatalf("type filter returned %d events, want 2", len(got.Events))
	}
	for _, q := range []string{"?type=triage_accepted", "?limit=0", "?cursor=bogus", "?projectId=nope"} {
		r := do(adminCookies, http.MethodGet, "/api/v1/activity"+q, "")
		r.Body.Close()
		if r.StatusCode != http.StatusBadRequest {
			t.Errorf("GET activity%s status = %d, want 400", q, r.StatusCode)
		}
	}

	// The reader never sees project B, even when asking for it.
	readerView := list(readerCookies, "")
	if len(readerView.Events) != 4 || readerView.UnseenCount != 3 {
		t.Fatalf("reader events=%d unseen=%d, want 4 and 3", len(readerView.Events), readerView.UnseenCount)
	}
	for _, ev := range readerView.Events {
		if ev.Project.ID != projectA.String() {
			t.Fatalf("reader saw an event from project %s", ev.Project.ID)
		}
	}
	if got := list(readerCookies, "?projectId="+projectB.String()); len(got.Events) != 0 {
		t.Fatalf("reader got %d events for a hidden project", len(got.Events))
	}

	// Marking up to an event leaves newer ones unseen; marking without a bound clears everything.
	markResp := do(adminCookies, http.MethodPost, "/api/v1/activity/seen", fmt.Sprintf(`{"until":%q}`, tie.Format(time.RFC3339Nano)))
	markResp.Body.Close()
	if markResp.StatusCode != http.StatusOK {
		t.Fatalf("mark seen status = %d", markResp.StatusCode)
	}
	if got := list(adminCookies, ""); got.UnseenCount != 1 || got.SeenAt == nil {
		t.Fatalf("after partial mark: unseen=%d seenAt=%v, want 1", got.UnseenCount, got.SeenAt)
	}
	markResp = do(adminCookies, http.MethodPost, "/api/v1/activity/seen", "")
	markResp.Body.Close()
	if got := list(adminCookies, ""); got.UnseenCount != 0 {
		t.Fatalf("after full mark: unseen=%d, want 0", got.UnseenCount)
	}
	// An older bound never moves the marker back.
	markResp = do(adminCookies, http.MethodPost, "/api/v1/activity/seen", fmt.Sprintf(`{"until":%q}`, now.Add(-48*time.Hour).Format(time.RFC3339Nano)))
	markResp.Body.Close()
	if got := list(adminCookies, ""); got.UnseenCount != 0 {
		t.Fatalf("older bound moved the marker back: unseen=%d", got.UnseenCount)
	}
	// The marker is per user.
	if got := list(readerCookies, ""); got.UnseenCount != 3 {
		t.Fatalf("reader unseen after admin marked = %d, want 3", got.UnseenCount)
	}

	addEvent(findingA, "resolved", time.Now().UTC().Add(time.Second), "")
	if got := list(adminCookies, ""); got.UnseenCount != 1 {
		t.Fatalf("new event after mark: unseen=%d, want 1", got.UnseenCount)
	}
}
