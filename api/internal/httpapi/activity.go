package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"warden/api/internal/store/sqlc"
)

// activityEventTypes are the finding events that answer "what changed and needs attention".
// Triage decisions and withdrawals are left out: they are actions people took, not news.
var activityEventTypes = []string{
	"opened", "reopened", "acceptance_expired",
	"kev_added", "epss_increased", "fix_available",
	"resolved",
}

const (
	activityDefaultLimit = 50
	activityMaxLimit     = 200
	// A user who never opened the feed sees the last week as unseen instead of their whole history.
	activityFirstVisitWindow = 7 * 24 * time.Hour
)

type activityCursor struct {
	CreatedAt time.Time `json:"t"`
	ID        uuid.UUID `json:"id"`
}

func encodeActivityCursor(c activityCursor) string {
	raw, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeActivityCursor(s string) (activityCursor, error) {
	var c activityCursor
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, err
	}
	if c.ID == uuid.Nil || c.CreatedAt.IsZero() {
		return c, errors.New("incomplete cursor")
	}
	return c, nil
}

type activityFindingDTO struct {
	ID             uuid.UUID          `json:"id"`
	Status         sqlc.FindingStatus `json:"status"`
	CanonicalID    string             `json:"canonicalId"`
	Title          string             `json:"title"`
	Severity       sqlc.Severity      `json:"severity"`
	InKEV          bool               `json:"inKev"`
	EPSS           *float32           `json:"epss"`
	PackageName    string             `json:"packageName"`
	PackageVersion string             `json:"packageVersion"`
	FixedVersion   *string            `json:"fixedVersion"`
}

type activityProjectDTO struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
}

type activityEventDTO struct {
	ID        uuid.UUID          `json:"id"`
	Type      string             `json:"type"`
	Note      *string            `json:"note"`
	Details   json.RawMessage    `json:"details"`
	CreatedAt time.Time          `json:"createdAt"`
	Finding   activityFindingDTO `json:"finding"`
	Project   activityProjectDTO `json:"project"`
}

// visibleProjectIDs returns the projects the caller can read. Authorization happens here,
// in the API, so the feed never leaks events from projects outside the caller's roles.
func (s *Server) visibleProjectIDs(r *http.Request) ([]uuid.UUID, error) {
	p, _ := principalFromContext(r.Context())
	projects, err := s.store.Queries.ListProjectsWithGroup(r.Context())
	if err != nil {
		return nil, err
	}
	ids := make([]uuid.UUID, 0, len(projects))
	for _, proj := range projects {
		if p.CanReadProject(proj.OrganizationID, proj.GroupID, proj.ID) {
			ids = append(ids, proj.ID)
		}
	}
	return ids, nil
}

func parseActivityTypes(raw string) ([]string, bool) {
	if strings.TrimSpace(raw) == "" {
		return activityEventTypes, true
	}
	allowed := make(map[string]struct{}, len(activityEventTypes))
	for _, t := range activityEventTypes {
		allowed[t] = struct{}{}
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if _, ok := allowed[part]; !ok {
			return nil, false
		}
		out = append(out, part)
	}
	return out, true
}

func (s *Server) activitySeenAt(r *http.Request, userID uuid.UUID) (*time.Time, error) {
	seen, err := s.store.Queries.GetUserActivitySeen(r.Context(), userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &seen, nil
}

func (s *Server) handleListActivity(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()

	types, ok := parseActivityTypes(q.Get("type"))
	if !ok {
		writeError(w, http.StatusBadRequest, "Unknown activity type")
		return
	}

	limit := activityDefaultLimit
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			writeError(w, http.StatusBadRequest, "Invalid limit")
			return
		}
		limit = min(n, activityMaxLimit)
	}

	params := sqlc.ListActivityParams{EventTypes: types, RowLimit: int32(limit + 1)}
	if raw := strings.TrimSpace(q.Get("cursor")); raw != "" {
		c, err := decodeActivityCursor(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "Invalid cursor")
			return
		}
		params.BeforeCreatedAt = &c.CreatedAt
		params.BeforeID = &c.ID
	}

	visible, err := s.visibleProjectIDs(r)
	if err != nil {
		s.logger.Error("list visible projects", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list activity")
		return
	}
	params.ProjectIds = visible
	if raw := strings.TrimSpace(q.Get("projectId")); raw != "" {
		pid, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "Invalid projectId")
			return
		}
		params.ProjectIds = []uuid.UUID{}
		for _, id := range visible {
			if id == pid {
				params.ProjectIds = []uuid.UUID{pid}
				break
			}
		}
	}

	rows, err := s.store.Queries.ListActivity(ctx, params)
	if err != nil {
		s.logger.Error("list activity", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list activity")
		return
	}

	var nextCursor *string
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[len(rows)-1]
		c := encodeActivityCursor(activityCursor{CreatedAt: last.CreatedAt, ID: last.ID})
		nextCursor = &c
	}

	events := make([]activityEventDTO, 0, len(rows))
	for _, row := range rows {
		var details json.RawMessage
		if len(row.Details) > 0 {
			details = row.Details
		}
		events = append(events, activityEventDTO{
			ID:        row.ID,
			Type:      row.EventType,
			Note:      row.Note,
			Details:   details,
			CreatedAt: row.CreatedAt,
			Finding: activityFindingDTO{
				ID:             row.FindingID,
				Status:         row.FindingStatus,
				CanonicalID:    row.CanonicalID,
				Title:          row.AdvisoryTitle,
				Severity:       row.Severity,
				InKEV:          row.InKev,
				EPSS:           row.Epss,
				PackageName:    row.PackageName,
				PackageVersion: row.PackageVersion,
				FixedVersion:   row.FixedVersion,
			},
			Project: activityProjectDTO{ID: row.ProjectID, Name: row.ProjectName},
		})
	}

	p, _ := principalFromContext(ctx)
	seenAt, err := s.activitySeenAt(r, p.User.ID)
	if err != nil {
		s.logger.Error("get activity seen marker", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list activity")
		return
	}
	since := time.Now().UTC().Add(-activityFirstVisitWindow)
	if seenAt != nil {
		since = *seenAt
	}
	// The unseen count ignores the type and project filters so the sidebar badge stays stable.
	unseen, err := s.store.Queries.CountActivitySince(ctx, sqlc.CountActivitySinceParams{
		ProjectIds: visible,
		EventTypes: activityEventTypes,
		Since:      since,
	})
	if err != nil {
		s.logger.Error("count unseen activity", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list activity")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"events":      events,
		"nextCursor":  nextCursor,
		"seenAt":      seenAt,
		"unseenCount": unseen,
	})
}

func (s *Server) handleMarkActivitySeen(w http.ResponseWriter, r *http.Request) {
	var body struct {
		// Until lets the client mark only what it rendered, so events that arrive while
		// the page is open stay unseen.
		Until *time.Time `json:"until"`
	}
	if err := decodeJSON(r, &body, true); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON body")
		return
	}

	now := time.Now().UTC()
	seenAt := now
	if body.Until != nil && body.Until.Before(now) {
		seenAt = body.Until.UTC()
	}

	p, _ := principalFromContext(r.Context())
	stored, err := s.store.Queries.MarkUserActivitySeen(r.Context(), sqlc.MarkUserActivitySeenParams{
		UserID: p.User.ID,
		SeenAt: seenAt,
	})
	if err != nil {
		s.logger.Error("mark activity seen", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update activity")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"seenAt": stored})
}
