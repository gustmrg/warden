package httpapi

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"warden/api/internal/auth"
	"warden/api/internal/store/sqlc"
)

func TestEventBrokerOrgIsolationAndBroadcast(t *testing.T) {
	broker := newEventBroker()
	orgA := uuid.New()
	orgB := uuid.New()
	projA := uuid.New()

	chA, unsubA := broker.Subscribe(map[uuid.UUID]struct{}{orgA: {}})
	defer unsubA()
	chB, unsubB := broker.Subscribe(map[uuid.UUID]struct{}{orgB: {}})
	defer unsubB()

	broker.Publish(orgA, LiveEvent{Type: "inventory_ingested", ProjectID: &projA})

	select {
	case ev := <-chA:
		if ev.Type != "inventory_ingested" || ev.ProjectID == nil || *ev.ProjectID != projA {
			t.Fatalf("unexpected event for orgA: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for orgA event")
	}

	select {
	case ev := <-chB:
		t.Fatalf("orgB should not receive orgA event, got %+v", ev)
	default:
	}

	broker.Publish(uuid.Nil, LiveEvent{Type: "sync_completed"})

	for name, ch := range map[string]<-chan LiveEvent{"orgA": chA, "orgB": chB} {
		select {
		case ev := <-ch:
			if ev.Type != "sync_completed" {
				t.Fatalf("%s expected sync_completed, got %+v", name, ev)
			}
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for broadcast on %s", name)
		}
	}
}

func TestHandleEventsStreamsThroughStatusRecorder(t *testing.T) {
	orgID := uuid.New()
	projID := uuid.New()
	srv := &Server{
		events: newEventBroker(),
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	handler := srv.logMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := auth.Principal{
			Roles: []sqlc.RoleAssignment{{OrganizationID: orgID, Role: sqlc.UserRoleReader, ScopeType: sqlc.RoleScopeTypeOrganization, ScopeID: orgID}},
		}
		srv.handleEvents(w, r.WithContext(withPrincipal(r.Context(), p)))
	}))

	ts := httptest.NewServer(handler)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("expected text/event-stream, got %q", ct)
	}

	reader := bufio.NewReader(resp.Body)
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read initial comment: %v", err)
	}
	if strings.TrimSpace(line) != ": connected" {
		t.Fatalf("expected : connected, got %q", line)
	}
	// consome linha em branco após ": connected"
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatalf("read separator: %v", err)
	}

	srv.NotifyUpdate(orgID, "inventory_ingested", &projID)

	eventLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read event line: %v", err)
	}
	if strings.TrimSpace(eventLine) != "event: update" {
		t.Fatalf("expected event: update, got %q", eventLine)
	}

	dataLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read data line: %v", err)
	}
	rawJSON := strings.TrimPrefix(strings.TrimSpace(dataLine), "data: ")
	var got LiveEvent
	if err := json.Unmarshal([]byte(rawJSON), &got); err != nil {
		t.Fatalf("unmarshal event payload %q: %v", rawJSON, err)
	}
	if got.Type != "inventory_ingested" || got.ProjectID == nil || *got.ProjectID != projID {
		t.Fatalf("unexpected payload: %+v", got)
	}
}
