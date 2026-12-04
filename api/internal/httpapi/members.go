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
		s.logger.Error("list groups", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list groups")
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
		writeError(w, http.StatusForbidden, "Only admins can manage members")
		return
	}
	ctx := r.Context()
	users, err := s.store.Queries.ListUsersByOrg(ctx, p.User.OrganizationID)
	if err != nil {
		s.logger.Error("list members", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list members")
		return
	}
	allRoles, err := s.store.Queries.ListRoleAssignmentsByOrg(ctx, p.User.OrganizationID)
	if err != nil {
		s.logger.Error("list roles", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list members")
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
		writeError(w, http.StatusForbidden, "Only admins can invite members")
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
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}

	addr, err := mail.ParseAddress(strings.TrimSpace(body.Email))
	if err != nil || !strings.Contains(addr.Address, "@") {
		writeError(w, http.StatusBadRequest, "Invalid email")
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
		writeError(w, http.StatusBadRequest, "Invalid role or scope (admin is only allowed on the organization)")
		return
	}

	scopeID := p.User.OrganizationID
	if scopeType != sqlc.RoleScopeTypeOrganization {
		if body.ScopeID == nil || strings.TrimSpace(*body.ScopeID) == "" {
			writeError(w, http.StatusBadRequest, "scopeId is required for group or project scope")
			return
		}
		parsed, err := uuid.Parse(strings.TrimSpace(*body.ScopeID))
		if err != nil {
			writeError(w, http.StatusBadRequest, "Invalid scopeId")
			return
		}
		scopeID = parsed
	}

	ctx := r.Context()
	if _, err := s.store.Queries.GetUserByOrgAndEmail(ctx, sqlc.GetUserByOrgAndEmailParams{
		OrganizationID: p.User.OrganizationID,
		Lower:          email,
	}); err == nil {
		writeError(w, http.StatusConflict, "A member with this email already exists")
		return
	} else if !errors.Is(err, pgx.ErrNoRows) {
		s.logger.Error("check duplicate email", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to invite member")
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
		s.logger.Error("invite member", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to invite member")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"member": toAuthUserDTO(createdUser, []sqlc.RoleAssignment{createdRole}),
	})
}

func (s *Server) handleDeleteMember(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFromContext(r.Context())
	if !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Only admins can remove members")
		return
	}
	targetID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Member not found")
		return
	}
	if targetID == p.User.ID {
		writeError(w, http.StatusConflict, "You cannot remove your own account")
		return
	}

	ctx := r.Context()
	deletedID, err := s.store.Queries.DeleteUser(ctx, sqlc.DeleteUserParams{
		ID:             targetID,
		OrganizationID: p.User.OrganizationID,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Member not found")
		return
	}
	if err != nil {
		s.logger.Error("remove member", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to remove member")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": deletedID})
}

func (s *Server) handleUpsertMemberRole(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFromContext(r.Context())
	if !p.IsAdmin() {
		writeError(w, http.StatusForbidden, "Only admins can manage roles")
		return
	}
	targetID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Member not found")
		return
	}

	var body struct {
		Role      string  `json:"role"`
		ScopeType string  `json:"scopeType"`
		ScopeID   *string `json:"scopeId"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}

	role := sqlc.UserRole(body.Role)
	scopeType := sqlc.RoleScopeType(body.ScopeType)
	if scopeType == "" {
		scopeType = sqlc.RoleScopeTypeOrganization
	}
	if !validateRoleAndScope(role, scopeType) {
		writeError(w, http.StatusBadRequest, "Invalid role or scope (admin is only allowed on the organization)")
		return
	}

	scopeID := p.User.OrganizationID
	if scopeType != sqlc.RoleScopeTypeOrganization {
		if body.ScopeID == nil || strings.TrimSpace(*body.ScopeID) == "" {
			writeError(w, http.StatusBadRequest, "scopeId is required")
			return
		}
		parsed, err := uuid.Parse(strings.TrimSpace(*body.ScopeID))
		if err != nil {
			writeError(w, http.StatusBadRequest, "Invalid scopeId")
			return
		}
		scopeID = parsed
	}

	ctx := r.Context()
	targetUser, err := s.store.Queries.GetUserByID(ctx, targetID)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && targetUser.OrganizationID != p.User.OrganizationID) {
		writeError(w, http.StatusNotFound, "Member not found")
		return
	}
	if err != nil {
		s.logger.Error("get member", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update role")
		return
	}

	// Prevent demoting the organization's last admin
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
					writeError(w, http.StatusConflict, "The organization must keep at least one admin")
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
		s.logger.Error("update member role", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update role")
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
		writeError(w, http.StatusForbidden, "Only admins can manage roles")
		return
	}
	targetID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Member not found")
		return
	}
	roleID, err := uuid.Parse(r.PathValue("roleId"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Role not found")
		return
	}

	ctx := r.Context()
	targetRoles, err := s.store.Queries.ListRoleAssignmentsByUser(ctx, targetID)
	if err != nil {
		s.logger.Error("list member roles", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to remove role")
		return
	}
	for _, tr := range targetRoles {
		if tr.ID == roleID && tr.Role == sqlc.UserRoleAdmin && tr.ScopeType == sqlc.RoleScopeTypeOrganization {
			admins, err := s.store.Queries.CountOrgAdmins(ctx, p.User.OrganizationID)
			if err == nil && admins <= 1 {
				writeError(w, http.StatusConflict, "The organization must keep at least one admin")
				return
			}
		}
	}

	deletedID, err := s.store.Queries.DeleteRoleAssignment(ctx, sqlc.DeleteRoleAssignmentParams{
		ID:             roleID,
		OrganizationID: p.User.OrganizationID,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Role not found")
		return
	}
	if err != nil {
		s.logger.Error("remove role", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to remove role")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": deletedID})
}

func (s *Server) handleListProjectMembers(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFromContext(r.Context())
	projectID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	}
	ctx := r.Context()
	proj, err := s.store.Queries.GetProjectByID(ctx, projectID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	}
	if err != nil {
		s.logger.Error("get project", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to load project")
		return
	}
	if !p.CanReadProject(proj.OrganizationID, proj.GroupID, proj.ID) {
		writeError(w, http.StatusForbidden, "No permission to access this project")
		return
	}

	users, err := s.store.Queries.ListUsersByOrg(ctx, proj.OrganizationID)
	if err != nil {
		s.logger.Error("list project members", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list members")
		return
	}
	allRoles, err := s.store.Queries.ListRoleAssignmentsByOrg(ctx, proj.OrganizationID)
	if err != nil {
		s.logger.Error("list project roles", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list members")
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
		writeError(w, http.StatusNotFound, "Project not found")
		return
	}
	ctx := r.Context()
	proj, err := s.store.Queries.GetProjectByID(ctx, projectID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	}
	if err != nil {
		s.logger.Error("get project", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to load project")
		return
	}
	if !p.CanMaintainProject(proj.OrganizationID, proj.GroupID, proj.ID) {
		writeError(w, http.StatusForbidden, "No permission to manage access to this project")
		return
	}

	var body struct {
		Email string `json:"email"`
		Role  string `json:"role"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}
	role := sqlc.UserRole(body.Role)
	if role != sqlc.UserRoleMaintainer && role != sqlc.UserRoleReader {
		writeError(w, http.StatusBadRequest, "Project role must be maintainer or reader")
		return
	}

	email := strings.ToLower(strings.TrimSpace(body.Email))
	if email == "" || !strings.Contains(email, "@") {
		writeError(w, http.StatusBadRequest, "Invalid email")
		return
	}

	user, err := s.store.Queries.GetUserByOrgAndEmail(ctx, sqlc.GetUserByOrgAndEmailParams{
		OrganizationID: proj.OrganizationID,
		Lower:          email,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		if !p.IsAdmin() {
			writeError(w, http.StatusNotFound, "User not found in the organization; ask an admin to invite them")
			return
		}
		user, err = s.store.Queries.CreateUser(ctx, sqlc.CreateUserParams{
			OrganizationID: proj.OrganizationID,
			Lower:          email,
			Name:           strings.Split(email, "@")[0],
		})
	}
	if err != nil {
		s.logger.Error("resolve project member", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to add member")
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
		s.logger.Error("assign project role", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to add member")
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
