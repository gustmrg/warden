package httpapi

import (
	"errors"
	"net/http"
	"net/mail"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"warden/api/internal/auth"
	"warden/api/internal/store/sqlc"
)

func (s *Server) handleListGroups(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFromContext(r.Context())
	rows, err := s.store.Queries.ListClientGroupsByOrg(r.Context(), p.User.OrganizationID)
	if err != nil {
		s.logger.Error("listar grupos", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao listar grupos")
		return
	}
	type groupDTO struct {
		ID   uuid.UUID `json:"id"`
		Name string    `json:"name"`
	}
	groups := make([]groupDTO, 0, len(rows))
	for _, g := range rows {
		groups = append(groups, groupDTO{ID: g.ID, Name: g.Name})
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": groups})
}

func (s *Server) handleListMembers(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFromContext(r.Context())
	if !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Apenas administradores podem gerenciar membros")
		return
	}
	ctx := r.Context()
	users, err := s.store.Queries.ListUsersByOrg(ctx, p.User.OrganizationID)
	if err != nil {
		s.logger.Error("listar membros", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao listar membros")
		return
	}
	allRoles, err := s.store.Queries.ListRoleAssignmentsByOrg(ctx, p.User.OrganizationID)
	if err != nil {
		s.logger.Error("listar papéis", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao listar membros")
		return
	}
	rolesByUser := make(map[uuid.UUID][]sqlc.RoleAssignment, len(users))
	for _, ra := range allRoles {
		rolesByUser[ra.UserID] = append(rolesByUser[ra.UserID], ra)
	}

	items := make([]authUserDTO, 0, len(users))
	for _, u := range users {
		items = append(items, toAuthUserDTO(u, rolesByUser[u.ID]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"members": items})
}

func validateRoleAndScope(role sqlc.UserRole, scopeType sqlc.RoleScopeType) bool {
	switch role {
	case sqlc.UserRoleAdmin, sqlc.UserRoleMaintainer, sqlc.UserRoleReader:
	default:
		return false
	}
	switch scopeType {
	case sqlc.RoleScopeTypeOrganization, sqlc.RoleScopeTypeGroup, sqlc.RoleScopeTypeProject:
	default:
		return false
	}
	if role == sqlc.UserRoleAdmin && scopeType != sqlc.RoleScopeTypeOrganization {
		return false
	}
	return true
}

func (s *Server) handleInviteMember(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFromContext(r.Context())
	if !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Apenas administradores podem convidar membros")
		return
	}

	var body struct {
		Email     string  `json:"email"`
		Name      string  `json:"name"`
		Role      string  `json:"role"`
		ScopeType string  `json:"scopeType"`
		ScopeID   *string `json:"scopeId"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Payload inválido")
		return
	}

	addr, err := mail.ParseAddress(strings.TrimSpace(body.Email))
	if err != nil || !strings.Contains(addr.Address, "@") {
		writeError(w, http.StatusBadRequest, "E-mail inválido")
		return
	}
	email := strings.ToLower(strings.TrimSpace(addr.Address))
	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = strings.Split(email, "@")[0]
	}

	role := sqlc.UserRole(body.Role)
	scopeType := sqlc.RoleScopeType(body.ScopeType)
	if scopeType == "" {
		scopeType = sqlc.RoleScopeTypeOrganization
	}
	if !validateRoleAndScope(role, scopeType) {
		writeError(w, http.StatusBadRequest, "Papel ou escopo inválido (admin só pode ser na organização)")
		return
	}

	scopeID := p.User.OrganizationID
	if scopeType != sqlc.RoleScopeTypeOrganization {
		if body.ScopeID == nil || strings.TrimSpace(*body.ScopeID) == "" {
			writeError(w, http.StatusBadRequest, "scopeId obrigatório para escopo de grupo ou projeto")
			return
		}
		parsed, err := uuid.Parse(strings.TrimSpace(*body.ScopeID))
		if err != nil {
			writeError(w, http.StatusBadRequest, "scopeId inválido")
			return
		}
		scopeID = parsed
	}

	ctx := r.Context()
	if _, err := s.store.Queries.GetUserByOrgAndEmail(ctx, sqlc.GetUserByOrgAndEmailParams{
		OrganizationID: p.User.OrganizationID,
		Lower:          email,
	}); err == nil {
		writeError(w, http.StatusConflict, "Já existe um membro com este e-mail")
		return
	} else if !errors.Is(err, pgx.ErrNoRows) {
		s.logger.Error("verificar e-mail duplicado", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao convidar membro")
		return
	}

	var createdUser sqlc.AppUser
	var createdRole sqlc.RoleAssignment
	err = s.store.WithTx(ctx, func(q *sqlc.Queries) error {
		u, err := q.CreateUser(ctx, sqlc.CreateUserParams{
			OrganizationID: p.User.OrganizationID,
			Lower:          email,
			Name:           name,
		})
		if err != nil {
			return err
		}
		ra, err := q.UpsertRoleAssignment(ctx, sqlc.UpsertRoleAssignmentParams{
			OrganizationID: p.User.OrganizationID,
			UserID:         u.ID,
			Role:           role,
			ScopeType:      scopeType,
			ScopeID:        scopeID,
		})
		if err != nil {
			return err
		}
		createdUser = u
		createdRole = ra
		return nil
	})
	if err != nil {
		s.logger.Error("convidar membro", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao convidar membro")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"member": toAuthUserDTO(createdUser, []sqlc.RoleAssignment{createdRole}),
	})
}

func (s *Server) handleDeleteMember(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFromContext(r.Context())
	if !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Apenas administradores podem remover membros")
		return
	}
	targetID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Membro não encontrado")
		return
	}
	if targetID == p.User.ID {
		writeError(w, http.StatusConflict, "Não é possível remover a própria conta")
		return
	}

	ctx := r.Context()
	deletedID, err := s.store.Queries.DeleteUser(ctx, sqlc.DeleteUserParams{
		ID:             targetID,
		OrganizationID: p.User.OrganizationID,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Membro não encontrado")
		return
	}
	if err != nil {
		s.logger.Error("remover membro", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao remover membro")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": deletedID})
}

func (s *Server) handleUpsertMemberRole(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFromContext(r.Context())
	if !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Apenas administradores podem gerenciar papéis")
		return
	}
	targetID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Membro não encontrado")
		return
	}

	var body struct {
		Role      string  `json:"role"`
		ScopeType string  `json:"scopeType"`
		ScopeID   *string `json:"scopeId"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Payload inválido")
		return
	}

	role := sqlc.UserRole(body.Role)
	scopeType := sqlc.RoleScopeType(body.ScopeType)
	if scopeType == "" {
		scopeType = sqlc.RoleScopeTypeOrganization
	}
	if !validateRoleAndScope(role, scopeType) {
		writeError(w, http.StatusBadRequest, "Papel ou escopo inválido (admin só pode ser na organização)")
		return
	}

	scopeID := p.User.OrganizationID
	if scopeType != sqlc.RoleScopeTypeOrganization {
		if body.ScopeID == nil || strings.TrimSpace(*body.ScopeID) == "" {
			writeError(w, http.StatusBadRequest, "scopeId obrigatório")
			return
		}
		parsed, err := uuid.Parse(strings.TrimSpace(*body.ScopeID))
		if err != nil {
			writeError(w, http.StatusBadRequest, "scopeId inválido")
			return
		}
		scopeID = parsed
	}

	ctx := r.Context()
	targetUser, err := s.store.Queries.GetUserByID(ctx, targetID)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && targetUser.OrganizationID != p.User.OrganizationID) {
		writeError(w, http.StatusNotFound, "Membro não encontrado")
		return
	}
	if err != nil {
		s.logger.Error("buscar membro", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao atualizar papel")
		return
	}

	// Impede rebaixar o último admin da organização
	if scopeType == sqlc.RoleScopeTypeOrganization && role != sqlc.UserRoleAdmin {
		targetRoles, err := s.store.Queries.ListRoleAssignmentsByUser(ctx, targetID)
		if err == nil {
			wasAdmin := false
			for _, tr := range targetRoles {
				if tr.Role == sqlc.UserRoleAdmin && tr.ScopeType == sqlc.RoleScopeTypeOrganization {
					wasAdmin = true
					break
				}
			}
			if wasAdmin {
				admins, err := s.store.Queries.CountOrgAdmins(ctx, p.User.OrganizationID)
				if err == nil && admins <= 1 {
					writeError(w, http.StatusConflict, "A organização precisa manter pelo menos um administrador")
					return
				}
			}
		}
	}

	ra, err := s.store.Queries.UpsertRoleAssignment(ctx, sqlc.UpsertRoleAssignmentParams{
		OrganizationID: p.User.OrganizationID,
		UserID:         targetID,
		Role:           role,
		ScopeType:      scopeType,
		ScopeID:        scopeID,
	})
	if err != nil {
		s.logger.Error("atualizar papel do membro", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao atualizar papel")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"role": roleAssignmentDTO{
			ID:        ra.ID,
			Role:      ra.Role,
			ScopeType: ra.ScopeType,
			ScopeID:   ra.ScopeID,
		},
	})
}

func (s *Server) handleDeleteMemberRole(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFromContext(r.Context())
	if !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Apenas administradores podem gerenciar papéis")
		return
	}
	targetID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Membro não encontrado")
		return
	}
	roleID, err := uuid.Parse(r.PathValue("roleId"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Papel não encontrado")
		return
	}

	ctx := r.Context()
	targetRoles, err := s.store.Queries.ListRoleAssignmentsByUser(ctx, targetID)
	if err != nil {
		s.logger.Error("listar papéis do membro", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao remover papel")
		return
	}
	for _, tr := range targetRoles {
		if tr.ID == roleID && tr.Role == sqlc.UserRoleAdmin && tr.ScopeType == sqlc.RoleScopeTypeOrganization {
			admins, err := s.store.Queries.CountOrgAdmins(ctx, p.User.OrganizationID)
			if err == nil && admins <= 1 {
				writeError(w, http.StatusConflict, "A organização precisa manter pelo menos um administrador")
				return
			}
		}
	}

	deletedID, err := s.store.Queries.DeleteRoleAssignment(ctx, sqlc.DeleteRoleAssignmentParams{
		ID:             roleID,
		OrganizationID: p.User.OrganizationID,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Papel não encontrado")
		return
	}
	if err != nil {
		s.logger.Error("remover papel", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao remover papel")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": deletedID})
}

func (s *Server) handleListProjectMembers(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFromContext(r.Context())
	projectID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Projeto não encontrado")
		return
	}
	ctx := r.Context()
	proj, err := s.store.Queries.GetProjectByID(ctx, projectID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Projeto não encontrado")
		return
	}
	if err != nil {
		s.logger.Error("buscar projeto", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao buscar projeto")
		return
	}
	if !p.CanReadProject(proj.OrganizationID, proj.GroupID, proj.ID) {
		writeError(w, http.StatusForbidden, "Sem permissão para acessar este projeto")
		return
	}

	users, err := s.store.Queries.ListUsersByOrg(ctx, proj.OrganizationID)
	if err != nil {
		s.logger.Error("listar membros do projeto", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao listar membros")
		return
	}
	allRoles, err := s.store.Queries.ListRoleAssignmentsByOrg(ctx, proj.OrganizationID)
	if err != nil {
		s.logger.Error("listar papéis do projeto", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao listar membros")
		return
	}
	rolesByUser := make(map[uuid.UUID][]sqlc.RoleAssignment, len(users))
	for _, ra := range allRoles {
		rolesByUser[ra.UserID] = append(rolesByUser[ra.UserID], ra)
	}

	type projectMemberDTO struct {
		UserID    uuid.UUID          `json:"userId"`
		Name      string             `json:"name"`
		Email     string             `json:"email"`
		AvatarURL *string            `json:"avatarUrl"`
		Initials  string             `json:"initials"`
		Role      sqlc.UserRole      `json:"role"`
		ScopeType sqlc.RoleScopeType `json:"scopeType"`
		RoleID    uuid.UUID          `json:"roleId"`
	}

	var members []projectMemberDTO
	for _, u := range users {
		var best *sqlc.RoleAssignment
		for i := range rolesByUser[u.ID] {
			ra := rolesByUser[u.ID][i]
			matches := (ra.ScopeType == sqlc.RoleScopeTypeOrganization && ra.ScopeID == proj.OrganizationID) ||
				(ra.ScopeType == sqlc.RoleScopeTypeGroup && ra.ScopeID == proj.GroupID) ||
				(ra.ScopeType == sqlc.RoleScopeTypeProject && ra.ScopeID == proj.ID)
			if !matches {
				continue
			}
			if best == nil || auth.RoleRank(ra.Role) > auth.RoleRank(best.Role) {
				cp := ra
				best = &cp
			}
		}
		if best != nil {
			members = append(members, projectMemberDTO{
				UserID:    u.ID,
				Name:      u.Name,
				Email:     u.Email,
				AvatarURL: u.AvatarUrl,
				Initials:  userInitials(u.Name, u.Email),
				Role:      best.Role,
				ScopeType: best.ScopeType,
				RoleID:    best.ID,
			})
		}
	}
	if members == nil {
		members = []projectMemberDTO{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"members": members})
}

func (s *Server) handleAddProjectMember(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFromContext(r.Context())
	projectID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Projeto não encontrado")
		return
	}
	ctx := r.Context()
	proj, err := s.store.Queries.GetProjectByID(ctx, projectID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Projeto não encontrado")
		return
	}
	if err != nil {
		s.logger.Error("buscar projeto", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao buscar projeto")
		return
	}
	if !p.CanMaintainProject(proj.OrganizationID, proj.GroupID, proj.ID) {
		writeError(w, http.StatusForbidden, "Sem permissão para gerenciar acesso deste projeto")
		return
	}

	var body struct {
		Email string `json:"email"`
		Role  string `json:"role"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Payload inválido")
		return
	}
	role := sqlc.UserRole(body.Role)
	if role != sqlc.UserRoleMaintainer && role != sqlc.UserRoleReader {
		writeError(w, http.StatusBadRequest, "Papel no projeto deve ser maintainer ou reader")
		return
	}

	email := strings.ToLower(strings.TrimSpace(body.Email))
	if email == "" || !strings.Contains(email, "@") {
		writeError(w, http.StatusBadRequest, "E-mail inválido")
		return
	}

	user, err := s.store.Queries.GetUserByOrgAndEmail(ctx, sqlc.GetUserByOrgAndEmailParams{
		OrganizationID: proj.OrganizationID,
		Lower:          email,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		if !p.IsAdmin() {
			writeError(w, http.StatusNotFound, "Usuário não encontrado na organização; peça a um admin para convidá-lo")
			return
		}
		user, err = s.store.Queries.CreateUser(ctx, sqlc.CreateUserParams{
			OrganizationID: proj.OrganizationID,
			Lower:          email,
			Name:           strings.Split(email, "@")[0],
		})
	}
	if err != nil {
		s.logger.Error("resolver membro do projeto", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao adicionar membro")
		return
	}

	ra, err := s.store.Queries.UpsertRoleAssignment(ctx, sqlc.UpsertRoleAssignmentParams{
		OrganizationID: proj.OrganizationID,
		UserID:         user.ID,
		Role:           role,
		ScopeType:      sqlc.RoleScopeTypeProject,
		ScopeID:        proj.ID,
	})
	if err != nil {
		s.logger.Error("atribuir papel no projeto", "error", err)
		writeError(w, http.StatusInternalServerError, "Erro ao adicionar membro")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"role": roleAssignmentDTO{
			ID:        ra.ID,
			Role:      ra.Role,
			ScopeType: ra.ScopeType,
			ScopeID:   ra.ScopeID,
		},
	})
}
