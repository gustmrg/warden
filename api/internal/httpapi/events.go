package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/google/uuid"
)

const (
	sseSubscriberBuffer = 8
	sseKeepaliveEvery   = 25 * time.Second
)

// LiveEvent is a relevant update sent to connected browsers over SSE.
type LiveEvent struct {
	Type      string     `json:"type"`
	ProjectID *uuid.UUID `json:"projectId,omitempty"`
}

type eventSubscriber struct {
	orgs map[uuid.UUID]struct{}
	ch   chan LiveEvent
}

type eventBroker struct {
	mu   sync.RWMutex
	subs map[*eventSubscriber]struct{}
}

func newEventBroker() *eventBroker {
	return &eventBroker{
		subs: make(map[*eventSubscriber]struct{}),
	}
}

func (b *eventBroker) Subscribe(orgs map[uuid.UUID]struct{}) (<-chan LiveEvent, func()) {
	copied := make(map[uuid.UUID]struct{}, len(orgs))
	for id := range orgs {
		copied[id] = struct{}{}
	}
	sub := &eventSubscriber{
		orgs: copied,
		ch:   make(chan LiveEvent, sseSubscriberBuffer),
	}
	b.mu.Lock()
	b.subs[sub] = struct{}{}
	b.mu.Unlock()

	return sub.ch, func() {
		b.mu.Lock()
		delete(b.subs, sub)
		b.mu.Unlock()
	}
}

// Publish sends the event to the organization's subscribers (or to everyone when orgID == uuid.Nil).
// It never blocks: if a client is slow and its buffer fills up, the event is dropped.
func (b *eventBroker) Publish(orgID uuid.UUID, ev LiveEvent) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	for sub := range b.subs {
		if orgID != uuid.Nil {
			if _, ok := sub.orgs[orgID]; !ok {
				continue
			}
		}
		select {
		case sub.ch <- ev:
		default:
		}
	}
}

// NotifyUpdate publishes a real-time update to connected dashboards.
func (s *Server) NotifyUpdate(orgID uuid.UUID, eventType string, projectID *uuid.UUID) {
	if s == nil || s.events == nil {
		return
	}
	s.events.Publish(orgID, LiveEvent{
		Type:      eventType,
		ProjectID: projectID,
	})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	orgs := make(map[uuid.UUID]struct{})
	if p, ok := principalFromContext(r.Context()); ok {
		for _, role := range p.Roles {
			orgs[role.OrganizationID] = struct{}{}
		}
	}

	ch, unsubscribe := s.events.Subscribe(orgs)
	defer unsubscribe()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	rc := http.NewResponseController(w)
	if _, err := fmt.Fprint(w, ": connected\n\n"); err != nil {
		return
	}
	if err := rc.Flush(); err != nil {
		return
	}

	keepalive := time.NewTicker(sseKeepaliveEvery)
	defer keepalive.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-keepalive.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
		case ev := <-ch:
			payload, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			if _, err := fmt.Fprintf(w, "event: update\ndata: %s\n\n", payload); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
		}
	}
}
