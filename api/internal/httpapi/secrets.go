package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"warden/api/internal/auth"
	"warden/api/internal/secretscan"
	"warden/api/internal/store/sqlc"
)

const (
	maxSecretReportBytes  = 5 * 1024 * 1024
	minSecretTriageNote   = 5
	maxSecretTriageNote   = 2000
	maxSecretExceptionLen = 500
)

type secretFindingDTO struct {
	ID            uuid.UUID         `json:"id"`
	ProjectID     uuid.UUID         `json:"projectId"`
	ProjectName   string            `json:"projectName"`
	Fingerprint   string            `json:"fingerprint"`
	KeyVersion    int32             `json:"keyVersion"`
	Scanner       string            `json:"scanner"`
	RuleID        string            `json:"ruleId"`
	Description   *string           `json:"description"`
	File          string            `json:"file"`
	Line          *int32            `json:"line"`
	Commit        string            `json:"commit"`
	Branch        *string           `json:"branch"`
	Verified      *bool             `json:"verified"`
	Status        sqlc.SecretStatus `json:"status"`
	FirstSeenAt   time.Time         `json:"firstSeenAt"`
	LastSeenAt    time.Time         `json:"lastSeenAt"`
	DecidedBy     *string           `json:"decidedBy"`
	Justification *string           `json:"justification"`
	DecidedAt     *time.Time        `json:"decidedAt"`
}

type secretExceptionDTO struct {
	ID        uuid.UUID `json:"id"`
	ProjectID uuid.UUID `json:"projectId"`
	Kind      string    `json:"kind"`
	Value     string    `json:"value"`
	Note      *string   `json:"note"`
	CreatedBy *string   `json:"createdBy"`
	CreatedAt time.Time `json:"createdAt"`
}

func toSecretExceptionDTO(e sqlc.SecretException) secretExceptionDTO {
	return secretExceptionDTO{
		ID:        e.ID,
		ProjectID: e.ProjectID,
		Kind:      e.Kind,
		Value:     e.Value,
		Note:      e.Note,
		CreatedBy: e.CreatedBy,
		CreatedAt: e.CreatedAt,
	}
}

func (s *Server) handleIngestSecrets(w http.ResponseWriter, r *http.Request) {
	tokenRow, ok := s.authenticateIngestToken(w, r)
	if !ok {
		return
	}
	ctx := r.Context()

	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxSecretReportBytes))
	// Rejecting unknown fields keeps raw Gitleaks/TruffleHog reports, which
	// carry the secret values, from being accepted by mistake.
	dec.DisallowUnknownFields()
	var report secretscan.Report
	if err := dec.Decode(&report); err != nil || dec.More() {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "Payload excede o limite de 5 MiB")
			return
		}
		writeError(w, http.StatusBadRequest, "Payload inválido: envie o relatório sanitizado gerado para o Warden, nunca o JSON bruto do scanner")
		return
	}
	if err := report.Validate(); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	key, err := s.store.Queries.GetOrganizationSecretKey(ctx, tokenRow.OrganizationID)
	if err != nil {
		s.logger.Error("buscar chave de fingerprint", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao processar relatório de segredos")
		return
	}
	if key.SecretKeyVersion == 0 {
		writeError(w, http.StatusConflict, "A organização ainda não tem chave de fingerprint: um admin precisa gerá-la no Warden")
		return
	}
	if report.KeyVersion != key.SecretKeyVersion {
		writeError(w, http.StatusConflict, fmt.Sprintf(
			"Chave de fingerprint v%d não é a atual (v%d): atualize WARDEN_FINGERPRINT_KEY no CI",
			report.KeyVersion, key.SecretKeyVersion,
		))
		return
	}

	result, err := s.ingest.StoreSecretReport(ctx, tokenRow.ProjectID, tokenRow.OrganizationID, tokenRow.ProjectName, report)
	if err != nil {
		s.logger.Error("armazenar relatório de segredos", "projectId", tokenRow.ProjectID, "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao processar relatório de segredos")
		return
	}

	if result.Created+result.Updated > 0 {
		s.NotifyUpdate(tokenRow.OrganizationID, "secrets_ingested", &tokenRow.ProjectID)
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleGetSecretKey(w http.ResponseWriter, r *http.Request) {
	tenant, err := s.store.EnsureDefaultTenant(r.Context())
	if err != nil {
		s.logger.Error("garantir tenant padrão", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao buscar chave de fingerprint")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":   tenant.Organization.SecretKeyVersion,
		"createdAt": tenant.Organization.SecretKeyCreatedAt,
	})
}

// handleRotateSecretKey returns the new key once. Warden keeps only its
// version, so a leaked database cannot be used to brute-force fingerprints.
func (s *Server) handleRotateSecretKey(w http.ResponseWriter, r *http.Request) {
	if p, ok := principalFromContext(r.Context()); ok && !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Apenas administradores podem gerar a chave de fingerprint")
		return
	}
	ctx := r.Context()
	tenant, err := s.store.EnsureDefaultTenant(ctx)
	if err != nil {
		s.logger.Error("garantir tenant padrão", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao gerar chave de fingerprint")
		return
	}

	var (
		rawKey  string
		rotated sqlc.RotateOrganizationSecretKeyRow
	)
	err = s.store.WithTx(ctx, func(q *sqlc.Queries) error {
		var err error
		if rotated, err = q.RotateOrganizationSecretKey(ctx, tenant.Organization.ID); err != nil {
			return err
		}
		rawKey, err = secretscan.NewKey(rotated.SecretKeyVersion)
		return err
	})
	if err != nil {
		s.logger.Error("gerar chave de fingerprint", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao gerar chave de fingerprint")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"key":       rawKey,
		"version":   rotated.SecretKeyVersion,
		"createdAt": rotated.SecretKeyCreatedAt,
	})
}

func (s *Server) readableProjectIDs(ctx context.Context, p auth.Principal) (map[uuid.UUID]struct{}, error) {
	projects, err := s.store.Queries.ListProjectsWithGroup(ctx)
	if err != nil {
		return nil, err
	}
	visible := make(map[uuid.UUID]struct{}, len(projects))
	for _, proj := range projects {
		if p.CanReadProject(proj.OrganizationID, proj.GroupID, proj.ID) {
			visible[proj.ID] = struct{}{}
		}
	}
	return visible, nil
}

func (s *Server) handleListSecretFindings(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var params sqlc.ListSecretFindingsParams

	if raw := q.Get("projectId"); raw != "" {
		pid, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "projectId inválido")
			return
		}
		params.ProjectID = &pid
	}

	switch statusParam := q.Get("status"); statusParam {
	case "":
		st := sqlc.SecretStatusOpen
		params.Status = &st
	case "all":
	case string(sqlc.SecretStatusOpen), string(sqlc.SecretStatusRotated), string(sqlc.SecretStatusFalsePositive):
		st := sqlc.SecretStatus(statusParam)
		params.Status = &st
	default:
		writeError(w, http.StatusBadRequest, "status inválido")
		return
	}

	ctx := r.Context()
	p, _ := principalFromContext(ctx)
	visible, err := s.readableProjectIDs(ctx, p)
	if err != nil {
		s.logger.Error("listar projetos visíveis", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao listar segredos")
		return
	}

	rows, err := s.store.Queries.ListSecretFindings(ctx, params)
	if err != nil {
		s.logger.Error("listar segredos", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao listar segredos")
		return
	}

	items := make([]secretFindingDTO, 0, len(rows))
	for _, row := range rows {
		if _, ok := visible[row.ProjectID]; !ok {
			continue
		}
		items = append(items, secretFindingDTO{
			ID:            row.ID,
			ProjectID:     row.ProjectID,
			ProjectName:   row.ProjectName,
			Fingerprint:   row.Fingerprint,
			KeyVersion:    row.KeyVersion,
			Scanner:       row.Scanner,
			RuleID:        row.RuleID,
			Description:   row.Description,
			File:          row.FilePath,
			Line:          row.Line,
			Commit:        row.CommitSha,
			Branch:        row.Branch,
			Verified:      row.Verified,
			Status:        row.Status,
			FirstSeenAt:   row.FirstSeenAt,
			LastSeenAt:    row.LastSeenAt,
			DecidedBy:     row.DecidedBy,
			Justification: row.Justification,
			DecidedAt:     row.DecidedAt,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{"total": len(items), "secrets": items})
}

// loadSecretFinding resolves the {id} path value. On failure it writes the
// error response and returns false.
func (s *Server) loadSecretFinding(w http.ResponseWriter, r *http.Request) (sqlc.GetSecretFindingByIDRow, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Segredo não encontrado")
		return sqlc.GetSecretFindingByIDRow{}, false
	}
	row, err := s.store.Queries.GetSecretFindingByID(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Segredo não encontrado")
		return sqlc.GetSecretFindingByIDRow{}, false
	}
	if err != nil {
		s.logger.Error("buscar segredo", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao buscar segredo")
		return sqlc.GetSecretFindingByIDRow{}, false
	}
	return row, true
}

func (s *Server) handleGetSecretFinding(w http.ResponseWriter, r *http.Request) {
	row, ok := s.loadSecretFinding(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	p, _ := principalFromContext(ctx)
	if !p.CanReadProject(row.OrganizationID, row.GroupID, row.ProjectID) {
		writeError(w, http.StatusForbidden, "Sem permissão para acessar este segredo")
		return
	}

	eventRows, err := s.store.Queries.ListSecretFindingEvents(ctx, row.ID)
	if err != nil {
		s.logger.Error("listar eventos do segredo", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao buscar segredo")
		return
	}
	relatedRows, err := s.store.Queries.ListRelatedSecretFindings(ctx, sqlc.ListRelatedSecretFindingsParams{
		OrganizationID: row.OrganizationID,
		Fingerprint:    row.Fingerprint,
		ID:             row.ID,
	})
	if err != nil {
		s.logger.Error("listar segredos relacionados", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao buscar segredo")
		return
	}

	type eventDTO struct {
		ID          uuid.UUID          `json:"id"`
		ActorUserID *uuid.UUID         `json:"actorUserId"`
		EventType   string             `json:"eventType"`
		FromStatus  *sqlc.SecretStatus `json:"fromStatus"`
		ToStatus    *sqlc.SecretStatus `json:"toStatus"`
		Note        *string            `json:"note"`
		CreatedAt   time.Time          `json:"createdAt"`
	}
	events := make([]eventDTO, 0, len(eventRows))
	for _, ev := range eventRows {
		events = append(events, eventDTO{
			ID:          ev.ID,
			ActorUserID: ev.ActorUserID,
			EventType:   ev.EventType,
			FromStatus:  ev.FromStatus,
			ToStatus:    ev.ToStatus,
			Note:        ev.Note,
			CreatedAt:   ev.CreatedAt,
		})
	}

	type relatedDTO struct {
		ID          uuid.UUID         `json:"id"`
		ProjectID   uuid.UUID         `json:"projectId"`
		ProjectName string            `json:"projectName"`
		Status      sqlc.SecretStatus `json:"status"`
		FirstSeenAt time.Time         `json:"firstSeenAt"`
	}
	related := make([]relatedDTO, 0, len(relatedRows))
	for _, rel := range relatedRows {
		if !p.CanReadProject(row.OrganizationID, rel.GroupID, rel.ProjectID) {
			continue
		}
		related = append(related, relatedDTO{
			ID:          rel.ID,
			ProjectID:   rel.ProjectID,
			ProjectName: rel.ProjectName,
			Status:      rel.Status,
			FirstSeenAt: rel.FirstSeenAt,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"secret": secretFindingDTO{
			ID:            row.ID,
			ProjectID:     row.ProjectID,
			ProjectName:   row.ProjectName,
			Fingerprint:   row.Fingerprint,
			KeyVersion:    row.KeyVersion,
			Scanner:       row.Scanner,
			RuleID:        row.RuleID,
			Description:   row.Description,
			File:          row.FilePath,
			Line:          row.Line,
			Commit:        row.CommitSha,
			Branch:        row.Branch,
			Verified:      row.Verified,
			Status:        row.Status,
			FirstSeenAt:   row.FirstSeenAt,
			LastSeenAt:    row.LastSeenAt,
			DecidedBy:     row.DecidedBy,
			Justification: row.Justification,
			DecidedAt:     row.DecidedAt,
		},
		"events":  events,
		"related": related,
	})
}

func (s *Server) handlePatchSecretFinding(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Status       string `json:"status"`
		Note         string `json:"note"`
		AddException bool   `json:"addException"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Payload inválido")
		return
	}

	existing, ok := s.loadSecretFinding(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	p, _ := principalFromContext(ctx)
	if !p.CanMaintainProject(existing.OrganizationID, existing.GroupID, existing.ProjectID) {
		writeError(w, http.StatusForbidden, "Sem permissão para triar segredos deste projeto")
		return
	}

	to := sqlc.SecretStatus(body.Status)
	note := strings.TrimSpace(body.Note)
	switch to {
	case sqlc.SecretStatusRotated, sqlc.SecretStatusFalsePositive:
		if utf8.RuneCountInString(note) < minSecretTriageNote {
			writeError(w, http.StatusBadRequest, "Justificativa obrigatória")
			return
		}
	case sqlc.SecretStatusOpen:
	default:
		writeError(w, http.StatusBadRequest, "status inválido: use open, rotated ou false_positive")
		return
	}
	if utf8.RuneCountInString(note) > maxSecretTriageNote {
		writeError(w, http.StatusBadRequest, "Justificativa excede 2000 caracteres")
		return
	}
	if body.AddException && to != sqlc.SecretStatusFalsePositive {
		writeError(w, http.StatusBadRequest, "addException só vale para falsos positivos")
		return
	}
	if existing.Status == to {
		writeError(w, http.StatusConflict, "O segredo já está neste status")
		return
	}

	actor := strings.TrimSpace(p.User.Name)
	if actor == "" {
		actor = p.User.Email
	}
	triage := secretTriage{
		orgID:   existing.OrganizationID,
		to:      to,
		actor:   actor,
		actorID: p.User.ID,
		at:      time.Now().UTC(),
	}

	var (
		updated     sqlc.UpdateSecretFindingTriageRow
		alsoRotated int
	)
	err := s.store.WithTx(ctx, func(q *sqlc.Queries) error {
		var err error
		if updated, err = triage.apply(ctx, q, existing.ID, existing.Status, note); err != nil {
			return err
		}

		// Rotation is a property of the credential, not of the repository:
		// close the same secret everywhere else the user can maintain it.
		if to == sqlc.SecretStatusRotated {
			related, err := q.ListRelatedSecretFindings(ctx, sqlc.ListRelatedSecretFindingsParams{
				OrganizationID: existing.OrganizationID,
				Fingerprint:    existing.Fingerprint,
				ID:             existing.ID,
			})
			if err != nil {
				return err
			}
			relatedNote := fmt.Sprintf("Rotacionado junto com o achado em %s: %s", existing.ProjectName, note)
			for _, rel := range related {
				if rel.Status != sqlc.SecretStatusOpen || !p.CanMaintainProject(existing.OrganizationID, rel.GroupID, rel.ProjectID) {
					continue
				}
				if _, err := triage.apply(ctx, q, rel.ID, rel.Status, relatedNote); err != nil {
					return err
				}
				alsoRotated++
			}
		}

		if body.AddException {
			_, err := q.UpsertSecretException(ctx, sqlc.UpsertSecretExceptionParams{
				OrganizationID: existing.OrganizationID,
				ProjectID:      existing.ProjectID,
				Kind:           "fingerprint",
				Value:          existing.Fingerprint,
				Note:           &note,
				CreatedBy:      &actor,
			})
			return err
		}
		return nil
	})
	if err != nil {
		s.logger.Error("triar segredo", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao atualizar segredo")
		return
	}

	s.NotifyUpdate(existing.OrganizationID, "secret_triaged", &existing.ProjectID)
	writeJSON(w, http.StatusOK, map[string]any{
		"secret": map[string]any{
			"id":            updated.ID,
			"status":        updated.Status,
			"justification": updated.Justification,
			"decidedBy":     updated.DecidedBy,
			"decidedAt":     updated.DecidedAt,
		},
		"alsoRotated": alsoRotated,
	})
}

type secretTriage struct {
	orgID   uuid.UUID
	to      sqlc.SecretStatus
	actor   string
	actorID uuid.UUID
	at      time.Time
}

func (t secretTriage) apply(ctx context.Context, q *sqlc.Queries, id uuid.UUID, from sqlc.SecretStatus, note string) (sqlc.UpdateSecretFindingTriageRow, error) {
	params := sqlc.UpdateSecretFindingTriageParams{ID: id, Status: t.to}
	var eventNote *string
	if note != "" {
		eventNote = &note
	}
	if t.to != sqlc.SecretStatusOpen {
		params.Justification = &note
		params.DecidedBy = &t.actor
		params.DecidedAt = &t.at
	}
	updated, err := q.UpdateSecretFindingTriage(ctx, params)
	if err != nil {
		return updated, err
	}
	to := t.to
	actorID := t.actorID
	err = q.CreateSecretFindingEvent(ctx, sqlc.CreateSecretFindingEventParams{
		OrganizationID:  t.orgID,
		SecretFindingID: id,
		ActorUserID:     &actorID,
		EventType:       "triage_" + string(t.to),
		FromStatus:      &from,
		ToStatus:        &to,
		Note:            eventNote,
	})
	return updated, err
}

// loadProjectFor resolves the {id} project and checks the principal's access.
// On failure it writes the error response and returns false.
func (s *Server) loadProjectFor(w http.ResponseWriter, r *http.Request, maintain bool) (sqlc.Project, auth.Principal, bool) {
	p, _ := principalFromContext(r.Context())
	projectID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Projeto não encontrado")
		return sqlc.Project{}, p, false
	}
	proj, err := s.store.Queries.GetProjectByID(r.Context(), projectID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Projeto não encontrado")
		return sqlc.Project{}, p, false
	}
	if err != nil {
		s.logger.Error("buscar projeto", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao buscar projeto")
		return sqlc.Project{}, p, false
	}
	allowed := p.CanReadProject(proj.OrganizationID, proj.GroupID, proj.ID)
	if maintain {
		allowed = p.CanMaintainProject(proj.OrganizationID, proj.GroupID, proj.ID)
	}
	if !allowed {
		writeError(w, http.StatusForbidden, "Sem permissão para acessar este projeto")
		return sqlc.Project{}, p, false
	}
	return proj, p, true
}

func (s *Server) handleListSecretExceptions(w http.ResponseWriter, r *http.Request) {
	proj, _, ok := s.loadProjectFor(w, r, false)
	if !ok {
		return
	}
	rows, err := s.store.Queries.ListSecretExceptionsByProject(r.Context(), proj.ID)
	if err != nil {
		s.logger.Error("listar exceções de segredos", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao listar exceções")
		return
	}
	items := make([]secretExceptionDTO, 0, len(rows))
	for _, row := range rows {
		items = append(items, toSecretExceptionDTO(row))
	}
	writeJSON(w, http.StatusOK, map[string]any{"exceptions": items})
}

func (s *Server) handleCreateSecretException(w http.ResponseWriter, r *http.Request) {
	proj, p, ok := s.loadProjectFor(w, r, true)
	if !ok {
		return
	}
	var body struct {
		Kind  string  `json:"kind"`
		Value string  `json:"value"`
		Note  *string `json:"note"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Payload inválido")
		return
	}
	value := strings.TrimSpace(body.Value)
	switch {
	case body.Kind != "path" && body.Kind != "rule" && body.Kind != "fingerprint":
		writeError(w, http.StatusBadRequest, "kind inválido: use path, rule ou fingerprint")
		return
	case value == "" || len(value) > maxSecretExceptionLen:
		writeError(w, http.StatusBadRequest, "value obrigatório (até 500 caracteres)")
		return
	case body.Kind == "fingerprint" && !secretscan.ValidFingerprint(value):
		writeError(w, http.StatusBadRequest, "fingerprint inválido")
		return
	case body.Note != nil && len(*body.Note) > maxSecretExceptionLen:
		writeError(w, http.StatusBadRequest, "note excede 500 caracteres")
		return
	}

	actor := strings.TrimSpace(p.User.Name)
	if actor == "" {
		actor = p.User.Email
	}
	created, err := s.store.Queries.UpsertSecretException(r.Context(), sqlc.UpsertSecretExceptionParams{
		OrganizationID: proj.OrganizationID,
		ProjectID:      proj.ID,
		Kind:           body.Kind,
		Value:          value,
		Note:           body.Note,
		CreatedBy:      &actor,
	})
	if err != nil {
		s.logger.Error("criar exceção de segredo", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao criar exceção")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"exception": toSecretExceptionDTO(created)})
}

func (s *Server) handleDeleteSecretException(w http.ResponseWriter, r *http.Request) {
	proj, _, ok := s.loadProjectFor(w, r, true)
	if !ok {
		return
	}
	exceptionID, err := uuid.Parse(r.PathValue("exceptionId"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Exceção não encontrada")
		return
	}
	deletedID, err := s.store.Queries.DeleteSecretException(r.Context(), sqlc.DeleteSecretExceptionParams{
		ID:        exceptionID,
		ProjectID: proj.ID,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Exceção não encontrada")
		return
	}
	if err != nil {
		s.logger.Error("excluir exceção de segredo", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao excluir exceção")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": deletedID})
}
