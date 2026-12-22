package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"warden/api/internal/store/sqlc"
)

// resolveOrganizationID returns the authenticated principal's organization ID,
// falling back to the default tenant only for unauthenticated internal/test calls.
func (s *Server) resolveOrganizationID(ctx context.Context) (uuid.UUID, error) {
	if p, ok := principalFromContext(ctx); ok && p.User.OrganizationID != uuid.Nil {
		return p.User.OrganizationID, nil
	}
	tenant, err := s.store.EnsureDefaultTenant(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	return tenant.Organization.ID, nil
}

// resolveDefaultGroupForOrg returns the first client group belonging to orgID,
// creating one if the organization has none yet.
func (s *Server) resolveDefaultGroupForOrg(ctx context.Context, orgID uuid.UUID) (sqlc.ClientGroup, error) {
	group, err := s.store.Queries.GetFirstClientGroupByOrg(ctx, orgID)
	if errors.Is(err, pgx.ErrNoRows) {
		return s.store.Queries.CreateClientGroup(ctx, sqlc.CreateClientGroupParams{
			OrganizationID: orgID,
			Name:           "Personal",
		})
	}
	return group, err
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeJSON(r *http.Request, dst any, allowEmpty bool) error {
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return err
	}
	if len(body) == 0 {
		if allowEmpty {
			return nil
		}
		return errors.New("JSON body is required")
	}
	return json.Unmarshal(body, dst)
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Vary", "Origin")
		} else {
			w.Header().Set("Access-Control-Allow-Origin", "*")
		}
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Commit")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
