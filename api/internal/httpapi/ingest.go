package httpapi

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"warden/api/internal/crypto"
	"warden/api/internal/sbom"
	"warden/api/internal/store/sqlc"
)

const maxIngestBodyBytes = 25 * 1024 * 1024

// authenticateIngestToken resolves the project ingest token sent by CI. On
// failure it writes the error response and returns false.
func (s *Server) authenticateIngestToken(w http.ResponseWriter, r *http.Request) (sqlc.GetActiveTokenWithProjectRow, bool) {
	authHeader := r.Header.Get("Authorization")
	if !strings.HasPrefix(authHeader, "Bearer ") {
		writeError(w, http.StatusUnauthorized, "Header Authorization: Bearer <token> obrigatório")
		return sqlc.GetActiveTokenWithProjectRow{}, false
	}

	rawToken := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
	if rawToken == "" {
		writeError(w, http.StatusUnauthorized, "Token inválido, expirado ou revogado")
		return sqlc.GetActiveTokenWithProjectRow{}, false
	}

	ctx := r.Context()
	tokenRow, err := s.store.Queries.GetActiveTokenWithProject(ctx, crypto.HashToken(rawToken))
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusUnauthorized, "Token inválido, expirado ou revogado")
		return sqlc.GetActiveTokenWithProjectRow{}, false
	}
	if err != nil {
		s.logger.Error("autenticar token de ingestão", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao autenticar token")
		return sqlc.GetActiveTokenWithProjectRow{}, false
	}

	now := time.Now().UTC()
	if tokenRow.ExpiresAt != nil && tokenRow.ExpiresAt.Before(now) {
		writeError(w, http.StatusUnauthorized, "Token inválido, expirado ou revogado")
		return sqlc.GetActiveTokenWithProjectRow{}, false
	}

	_ = s.store.Queries.TouchIngestTokenUsed(ctx, sqlc.TouchIngestTokenUsedParams{
		ID:         tokenRow.TokenID,
		LastUsedAt: &now,
	})
	return tokenRow, true
}

func (s *Server) handleIngest(w http.ResponseWriter, r *http.Request) {
	tokenRow, ok := s.authenticateIngestToken(w, r)
	if !ok {
		return
	}
	ctx := r.Context()

	defer r.Body.Close()
	limited := http.MaxBytesReader(w, r.Body, maxIngestBodyBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "Payload excede o limite de 25 MiB")
			return
		}
		writeError(w, http.StatusBadRequest, "Falha ao ler corpo da requisição")
		return
	}

	format, components, err := sbom.ParseInventory(body)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	commitSHA := strings.TrimSpace(r.Header.Get("X-Commit"))
	if commitSHA == "" {
		commitSHA = "unknown"
	}

	result, err := s.ingest.StoreInventory(ctx, tokenRow.ProjectID, tokenRow.OrganizationID, components, commitSHA, format)
	if err != nil {
		s.logger.Error("armazenar inventário", "projectId", tokenRow.ProjectID, "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao processar inventário")
		return
	}

	if result.Deduplicated {
		writeJSON(w, http.StatusOK, map[string]any{
			"deduplicated": true,
			"snapshotId":   result.SnapshotID,
			"projectId":    result.ProjectID,
			"message":      "Inventário idêntico ao snapshot vigente; nada alterado.",
		})
		return
	}

	s.NotifyUpdate(tokenRow.OrganizationID, "inventory_ingested", &tokenRow.ProjectID)
	writeJSON(w, http.StatusCreated, result)
}
