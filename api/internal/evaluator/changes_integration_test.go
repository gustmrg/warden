package evaluator_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"warden/api/internal/alerts"
	"warden/api/internal/crypto"
	"warden/api/internal/evaluator"
	"warden/api/internal/ingest"
	"warden/api/internal/sbom"
	"warden/api/internal/sources"
	"warden/api/internal/store"
	"warden/api/internal/store/sqlc"
)

// fakeFeeds serves OSV, KEV and EPSS responses whose enrichment can change between evaluations.
type fakeFeeds struct {
	mu    sync.Mutex
	inKEV bool
	epss  string
	fixed bool
}

func (f *fakeFeeds) set(inKEV bool, epss string, fixed bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inKEV, f.epss, f.fixed = inKEV, epss, fixed
}

func (f *fakeFeeds) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/osv/querybatch":
		_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-chg-1","modified":"2026-01-02T00:00:00Z"}]}]}`))
	case r.Method == http.MethodGet && r.URL.Path == "/osv/vulns/GHSA-chg-1":
		events := `[{"introduced":"0"}]`
		if f.fixed {
			events = `[{"introduced":"0"},{"fixed":"4.17.21"}]`
		}
		_, _ = fmt.Fprintf(w, `{
			"id":"GHSA-chg-1",
			"aliases":["CVE-2026-1111"],
			"summary":"Prototype pollution in lodash",
			"modified":"2026-01-02T00:00:00Z",
			"published":"2026-01-01T00:00:00Z",
			"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
			"affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":%s}]}]
		}`, events)
	case r.Method == http.MethodGet && r.URL.Path == "/kev":
		vulns := `[]`
		if f.inKEV {
			vulns = `[{"cveID":"CVE-2026-1111"}]`
		}
		_, _ = fmt.Fprintf(w, `{"catalogVersion":"2026.01.01","vulnerabilities":%s}`, vulns)
	case r.Method == http.MethodGet && r.URL.Path == "/epss":
		_, _ = fmt.Fprintf(w, `{"data":[{"cve":"CVE-2026-1111","epss":"%s"}]}`, f.epss)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	adminURL := os.Getenv("TEST_POSTGRES_URL")
	if adminURL == "" {
		t.Skip("set TEST_POSTGRES_URL to a PostgreSQL instance allowing CREATE DATABASE")
	}
	ctx := context.Background()
	adminConn, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		t.Fatalf("connect admin postgres: %v", err)
	}
	t.Cleanup(func() { _ = adminConn.Close(context.Background()) })

	dbName := "warden_eval_" + strings.ReplaceAll(uuid.NewString(), "-", "")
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
	return st
}

type recordedEvent struct {
	Type    string
	Note    string
	Details map[string]any
}

func findingEvents(t *testing.T, st *store.Store, projectID uuid.UUID) []recordedEvent {
	t.Helper()
	rows, err := st.Pool.Query(context.Background(), `
		SELECT e.event_type, COALESCE(e.note, ''), e.details
		FROM finding_event e JOIN finding f ON f.id = e.finding_id
		WHERE f.project_id = $1
		ORDER BY e.created_at, e.event_type`, projectID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []recordedEvent
	for rows.Next() {
		var ev recordedEvent
		var raw []byte
		if err := rows.Scan(&ev.Type, &ev.Note, &raw); err != nil {
			t.Fatal(err)
		}
		if raw != nil {
			if err := json.Unmarshal(raw, &ev.Details); err != nil {
				t.Fatal(err)
			}
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func eventTypes(events []recordedEvent) []string {
	types := make([]string, len(events))
	for i, ev := range events {
		types[i] = ev.Type
	}
	return types
}

func TestEvaluatorRecordsEnrichmentChangesPerFinding(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	feeds := &fakeFeeds{}
	feeds.set(false, "0.01", false)
	srv := httptest.NewServer(feeds)
	t.Cleanup(srv.Close)

	httpClient := srv.Client()
	key := make([]byte, 32)
	alertSvc := alerts.NewService(st, crypto.NewSecretBox(key), "https://warden.local", alerts.NewDiscordProvider(httpClient), slog.New(slog.NewTextHandler(io.Discard, nil)))
	evalSvc := evaluator.NewService(
		st,
		&sources.OSVClient{HTTPClient: httpClient, BaseURL: srv.URL + "/osv"},
		&sources.KEVClient{HTTPClient: httpClient, FeedURL: srv.URL + "/kev"},
		&sources.EPSSClient{HTTPClient: httpClient, BaseURL: srv.URL + "/epss"},
		sources.NewNVDClient(httpClient, ""),
		alertSvc,
	)
	ingestSvc := ingest.NewService(st, evalSvc)

	tenant, err := st.EnsureDefaultTenant(ctx)
	if err != nil {
		t.Fatal(err)
	}
	newProject := func(name string) uuid.UUID {
		p, err := st.Queries.CreateProject(ctx, sqlc.CreateProjectParams{
			OrganizationID:         tenant.Organization.ID,
			GroupID:                tenant.Group.ID,
			Name:                   name,
			ScanIntervalHours:      24,
			PrivatePackagePatterns: []string{},
			CollectionMode:         sqlc.CollectionModePush,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = ingestSvc.StoreInventory(ctx, p.ID, tenant.Organization.ID, []sbom.Component{{
			PURL: "pkg:npm/lodash@4.17.20", Ecosystem: "npm", Name: "lodash", Version: "4.17.20", IsDirect: true,
		}}, "abc123", sbom.FormatCycloneDX)
		if err != nil {
			t.Fatal(err)
		}
		return p.ID
	}
	evaluate := func(id uuid.UUID) {
		t.Helper()
		if _, err := evalSvc.EvaluateProject(ctx, id, evaluator.EvaluateOptions{}); err != nil {
			t.Fatal(err)
		}
	}

	projectA := newProject("api")
	projectB := newProject("worker")
	for _, id := range []uuid.UUID{projectA, projectB} {
		if got := eventTypes(findingEvents(t, st, id)); strings.Join(got, ",") != "opened" {
			t.Fatalf("new finding events = %v, want [opened]", got)
		}
	}

	// The advisory row is shared: evaluating A first must not hide the change from B.
	feeds.set(true, "0.3", true)
	evaluate(projectA)
	evaluate(projectB)
	for _, id := range []uuid.UUID{projectA, projectB} {
		events := findingEvents(t, st, id)
		if got := strings.Join(eventTypes(events), ","); got != "opened,epss_increased,fix_available,kev_added" {
			t.Fatalf("project %s events = %s", id, got)
		}
		for _, ev := range events {
			switch ev.Type {
			case "epss_increased":
				if ev.Note != "EPSS rose from 1.0% to 30.0%." || ev.Details["to"] != 0.3 {
					t.Fatalf("unexpected EPSS event: %+v", ev)
				}
			case "fix_available":
				if ev.Details["fixedVersion"] != "4.17.21" {
					t.Fatalf("unexpected fix event: %+v", ev)
				}
			}
		}
	}

	// Re-evaluating without changes must not repeat events.
	evaluate(projectA)
	if got := len(findingEvents(t, st, projectA)); got != 4 {
		t.Fatalf("expected 4 events after an unchanged evaluation, got %d", got)
	}

	// Accepted findings follow the data silently; open ones report the spike.
	findingsB, err := st.Queries.ListFindingsByProject(ctx, projectB)
	if err != nil || len(findingsB) != 1 {
		t.Fatalf("list findings of B: %v (%d)", err, len(findingsB))
	}
	if _, err := st.Queries.UpdateFindingTriage(ctx, sqlc.UpdateFindingTriageParams{
		ID:     findingsB[0].ID,
		Status: sqlc.FindingStatusAccepted,
	}); err != nil {
		t.Fatal(err)
	}
	feeds.set(true, "0.9", true)
	evaluate(projectA)
	evaluate(projectB)
	if got := eventTypes(findingEvents(t, st, projectA)); got[len(got)-1] != "epss_increased" || len(got) != 5 {
		t.Fatalf("project A events after spike = %v", got)
	}
	if got := len(findingEvents(t, st, projectB)); got != 4 {
		t.Fatalf("accepted finding got new events: %d", got)
	}
	findingsB, err = st.Queries.ListFindingsByProject(ctx, projectB)
	if err != nil {
		t.Fatal(err)
	}
	if findingsB[0].EpssBaseline == nil || *findingsB[0].EpssBaseline != 0.9 {
		t.Fatalf("accepted finding baseline = %v, want 0.9", findingsB[0].EpssBaseline)
	}
}
