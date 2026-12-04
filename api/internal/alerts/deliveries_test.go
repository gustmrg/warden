package alerts

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"warden/api/internal/crypto"
	"warden/api/internal/store"
	"warden/api/internal/store/sqlc"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestAlertDeliveriesIntegration(t *testing.T) {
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

	dbName := "warden_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := adminConn.Exec(ctx, fmt.Sprintf("CREATE DATABASE %s", dbName)); err != nil {
		t.Fatalf("create test db: %v", err)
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
		t.Fatalf("open test store: %v", err)
	}
	t.Cleanup(st.Close)

	if err := store.Migrate(ctx, st.Pool); err != nil {
		t.Fatalf("migrate test db: %v", err)
	}

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	secrets := crypto.NewSecretBox(key)

	var (
		mu      sync.Mutex
		handler func(*http.Request) (*http.Response, error)
		calls   atomic.Int32
	)
	setHandler := func(fn func(*http.Request) (*http.Response, error)) {
		mu.Lock()
		handler = fn
		mu.Unlock()
	}

	httpClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			mu.Lock()
			fn := handler
			mu.Unlock()
			return fn(r)
		}),
	}
	svc := NewService(st, secrets, "", NewDiscordProvider(httpClient), nil)

	tenant, err := st.EnsureDefaultTenant(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stale := int32(14)
	proj, err := st.Queries.CreateProject(ctx, sqlc.CreateProjectParams{
		OrganizationID:         tenant.Organization.ID,
		GroupID:                tenant.Group.ID,
		Name:                   "test",
		ScanIntervalHours:      12,
		StaleAfterDays:         &stale,
		PrivatePackagePatterns: []string{},
		CollectionMode:         sqlc.CollectionModePush,
	})
	if err != nil {
		t.Fatal(err)
	}
	encWebhook, err := secrets.Encrypt("https://example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	ch, err := st.Queries.CreateAlertChannel(ctx, sqlc.CreateAlertChannelParams{
		OrganizationID:      tenant.Organization.ID,
		Type:                sqlc.ChannelTypeDiscord,
		Name:                "test",
		WebhookUrlEncrypted: encWebhook,
		TargetHint:          "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Queries.CreateAlertRule(ctx, sqlc.CreateAlertRuleParams{
		OrganizationID:   tenant.Organization.ID,
		ChannelID:        ch.ID,
		MinSeverity:      sqlc.SeverityCritical,
		IncludeKev:       true,
		IncludeDev:       false,
		NotifyOnboarding: true,
	}); err != nil {
		t.Fatal(err)
	}

	input := ProjectAlertInput{
		ProjectID:      proj.ID,
		OrganizationID: proj.OrganizationID,
		ProjectName:    proj.Name,
		IsOnboarding:   true,
		Counts:         SeverityCounts{Critical: 1},
	}

	// 1. Rollback must not persist the delivery
	errRollback := errors.New("rollback")
	err = st.WithTx(ctx, func(q *sqlc.Queries) error {
		if err := svc.EnqueueProjectAlerts(ctx, q, input); err != nil {
			return err
		}
		return errRollback
	})
	if !errors.Is(err, errRollback) {
		t.Fatalf("expected rollback error, got %v", err)
	}
	if ok, err := svc.DeliverNextAlert(ctx); err != nil || ok {
		t.Fatalf("expected no delivery after rollback, got (%v, %v)", ok, err)
	}

	enqueue := func() {
		t.Helper()
		if err := st.WithTx(ctx, func(q *sqlc.Queries) error {
			return svc.EnqueueProjectAlerts(ctx, q, input)
		}); err != nil {
			t.Fatal(err)
		}
	}

	// 2. 503 schedules a retry with backoff
	enqueue()
	setHandler(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	if ok, err := svc.DeliverNextAlert(ctx); err != nil || !ok {
		t.Fatalf("expected delivery attempt, got (%v, %v)", ok, err)
	}

	var attempts int32
	var nextAt *time.Time
	if err := st.Pool.QueryRow(ctx, "SELECT attempts, next_attempt_at FROM alert_delivery").Scan(&attempts, &nextAt); err != nil {
		t.Fatal(err)
	}
	if attempts != 1 || nextAt == nil || !nextAt.After(time.Now()) {
		t.Fatalf("unexpected retry state: attempts=%d nextAt=%v", attempts, nextAt)
	}
	if ok, err := svc.DeliverNextAlert(ctx); err != nil || ok {
		t.Fatalf("expected not due yet, got (%v, %v)", ok, err)
	}

	// 3. SKIP LOCKED concurrency: a second worker does not take a locked delivery
	if _, err := st.Pool.Exec(ctx, "UPDATE alert_delivery SET next_attempt_at = to_timestamp(0)"); err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	setHandler(func(*http.Request) (*http.Response, error) {
		close(entered)
		<-release
		return &http.Response{StatusCode: 204, Body: io.NopCloser(strings.NewReader(""))}, nil
	})

	firstDone := make(chan bool, 1)
	go func() {
		ok, err := svc.DeliverNextAlert(ctx)
		if err != nil {
			t.Errorf("first worker error: %v", err)
		}
		firstDone <- ok
	}()
	<-entered

	secondOK, err := svc.DeliverNextAlert(ctx)
	close(release)
	if err != nil || secondOK {
		t.Fatalf("second worker should skip locked row, got (%v, %v)", secondOK, err)
	}
	if !<-firstDone {
		t.Fatal("first worker should have succeeded")
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 total HTTP calls, got %d", calls.Load())
	}
	var remaining int
	if err := st.Pool.QueryRow(ctx, "SELECT count(*) FROM alert_delivery").Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("expected 0 remaining deliveries, got %d", remaining)
	}

	// 4. 429 honors retry_after
	enqueue()
	setHandler(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: 429,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"retry_after":120}`)),
		}, nil
	})
	before := time.Now()
	if _, err := svc.DeliverNextAlert(ctx); err != nil {
		t.Fatal(err)
	}
	if err := st.Pool.QueryRow(ctx, "SELECT next_attempt_at FROM alert_delivery").Scan(&nextAt); err != nil {
		t.Fatal(err)
	}
	if nextAt == nil || nextAt.Before(before.Add(119*time.Second)) {
		t.Fatalf("expected retry_after >= 119s, got %v", nextAt)
	}

	// 5. 404 marks a permanent failure (next_attempt_at = NULL)
	if _, err := st.Pool.Exec(ctx, "UPDATE alert_delivery SET next_attempt_at = to_timestamp(0)"); err != nil {
		t.Fatal(err)
	}
	setHandler(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	if _, err := svc.DeliverNextAlert(ctx); err != nil {
		t.Fatal(err)
	}
	if err := st.Pool.QueryRow(ctx, "SELECT next_attempt_at FROM alert_delivery").Scan(&nextAt); err != nil {
		t.Fatal(err)
	}
	if nextAt != nil {
		t.Fatalf("expected nil next_attempt_at for permanent failure, got %v", nextAt)
	}
	if ok, err := svc.DeliverNextAlert(ctx); err != nil || ok {
		t.Fatalf("expected no further delivery, got (%v, %v)", ok, err)
	}
}
