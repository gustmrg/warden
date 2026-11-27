package httpapi

import (
	"net/http"
	"time"

	"github.com/google/uuid"
)

func (s *Server) handleListSources(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.Queries.ListSourceSyncs(r.Context())
	if err != nil {
		s.logger.Error("listar fontes", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao listar fontes")
		return
	}

	type sourceDTO struct {
		Source       string    `json:"source"`
		LastSyncedAt time.Time `json:"lastSyncedAt"`
		Cursor       *string   `json:"cursor"`
	}
	items := make([]sourceDTO, 0, len(rows))
	for _, row := range rows {
		items = append(items, sourceDTO{
			Source:       row.Source,
			LastSyncedAt: row.LastSyncedAt,
			Cursor:       row.Cursor,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"sources": items})
}

func (s *Server) handleTriggerSync(w http.ResponseWriter, r *http.Request) {
	if p, ok := principalFromContext(r.Context()); ok && !p.IsMaintainerSomewhere() {
		writeError(w, http.StatusForbidden, "Sem permissão para disparar sincronização")
		return
	}
	results, err := s.evaluator.EvaluateAllProjects(r.Context(), nil)
	if err != nil {
		s.logger.Error("sincronização manual falhou", "evaluatedProjects", len(results), "error", err)
		if len(results) > 0 {
			s.NotifyUpdate(uuid.Nil, "sync_completed", nil)
		}
		writeError(w, http.StatusInternalServerError, "Erro ao reavaliar projetos")
		return
	}
	s.NotifyUpdate(uuid.Nil, "sync_completed", nil)
	writeJSON(w, http.StatusOK, map[string]any{
		"syncedProjects": len(results),
		"results":        results,
	})
}
