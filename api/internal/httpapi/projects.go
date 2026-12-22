package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"warden/api/internal/crypto"
	"warden/api/internal/pull"
	"warden/api/internal/store/sqlc"
)

var branchPrefixPattern = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)

func validateGitBranchName(raw *string) (*string, bool) {
	if raw == nil {
		return nil, true
	}
	trimmed := strings.TrimSpace(*raw)
	if trimmed == "" {
		return nil, true
	}
	if len(trimmed) > 120 {
		return nil, false
	}
	if strings.HasPrefix(trimmed, "-") || strings.HasPrefix(trimmed, "/") || strings.HasSuffix(trimmed, "/") ||
		strings.HasSuffix(trimmed, ".") || strings.HasSuffix(trimmed, ".lock") ||
		strings.Contains(trimmed, "..") || strings.Contains(trimmed, "//") || strings.Contains(trimmed, "@{") ||
		strings.ContainsAny(trimmed, " \t\r\n~^:?*[\\") {
		return nil, false
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return nil, false
		}
	}
	return &trimmed, true
}

func validateBranchPrefix(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < 1 || len(trimmed) > 60 {
		return "", false
	}
	if !branchPrefixPattern.MatchString(trimmed) {
		return "", false
	}
	if strings.HasPrefix(trimmed, "-") || strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, ".") ||
		strings.Contains(trimmed, "..") || strings.Contains(trimmed, "//") || strings.HasSuffix(trimmed, ".lock") {
		return "", false
	}
	return trimmed, true
}

type projectDTO struct {
	ID                         uuid.UUID           `json:"id"`
	OrganizationID             uuid.UUID           `json:"organizationId"`
	GroupID                    uuid.UUID           `json:"groupId"`
	Name                       string              `json:"name"`
	CollectionMode             sqlc.CollectionMode `json:"collectionMode"`
	ScanIntervalHours          int32               `json:"scanIntervalHours"`
	StaleAfterDays             *int32              `json:"staleAfterDays"`
	PrivatePackagePatterns     []string            `json:"privatePackagePatterns"`
	RepoRef                    *string             `json:"repoRef"`
	GitCredentialID            *uuid.UUID          `json:"gitCredentialId"`
	RemediationGitCredentialID *uuid.UUID          `json:"remediationGitCredentialId"`
	DefaultAgentProfileID      *uuid.UUID          `json:"defaultAgentProfileId"`
	DefaultBaseBranch          *string             `json:"defaultBaseBranch"`
	BranchPrefix               string              `json:"branchPrefix"`
	OpenPrAsDraft              bool                `json:"openPrAsDraft"`
	RemediationTimeoutSeconds  *int32              `json:"remediationTimeoutSeconds"`
	LastEvaluatedAt            *time.Time          `json:"lastEvaluatedAt"`
	LastPullError              *string             `json:"lastPullError"`
	LastPullAttemptAt          *time.Time          `json:"lastPullAttemptAt"`
	CreatedAt                  time.Time           `json:"createdAt"`
	GroupName                  string              `json:"groupName,omitempty"`
}

type snapshotSummaryDTO struct {
	ID         uuid.UUID `json:"id"`
	CommitSha  string    `json:"commitSha"`
	ReceivedAt time.Time `json:"receivedAt"`
}

type projectListItemDTO struct {
	projectDTO
	Ecosystems      []string            `json:"ecosystems"`
	ComponentsCount int                 `json:"componentsCount"`
	LatestSnapshot  *snapshotSummaryDTO `json:"latestSnapshot"`
	TotalFindings   int                 `json:"totalFindings"`
}

type snapshotDTO struct {
	ID             uuid.UUID `json:"id"`
	OrganizationID uuid.UUID `json:"organizationId"`
	ProjectID      uuid.UUID `json:"projectId"`
	CommitSha      string    `json:"commitSha"`
	ContentHash    string    `json:"contentHash"`
	Source         string    `json:"source"`
	ReceivedAt     time.Time `json:"receivedAt"`
}

type projectTokenDTO struct {
	ID          uuid.UUID  `json:"id"`
	Name        string     `json:"name"`
	TokenPrefix string     `json:"tokenPrefix"`
	LastUsedAt  *time.Time `json:"lastUsedAt"`
	RevokedAt   *time.Time `json:"revokedAt"`
	CreatedAt   time.Time  `json:"createdAt"`
}

func toProjectDTO(p sqlc.Project, groupName string) projectDTO {
	patterns := p.PrivatePackagePatterns
	if patterns == nil {
		patterns = []string{}
	}
	return projectDTO{
		ID:                         p.ID,
		OrganizationID:             p.OrganizationID,
		GroupID:                    p.GroupID,
		Name:                       p.Name,
		CollectionMode:             p.CollectionMode,
		ScanIntervalHours:          p.ScanIntervalHours,
		StaleAfterDays:             p.StaleAfterDays,
		PrivatePackagePatterns:     patterns,
		RepoRef:                    p.RepoRef,
		GitCredentialID:            p.GitCredentialID,
		RemediationGitCredentialID: p.RemediationGitCredentialID,
		DefaultAgentProfileID:      p.DefaultAgentProfileID,
		DefaultBaseBranch:          p.DefaultBaseBranch,
		BranchPrefix:               p.BranchPrefix,
		OpenPrAsDraft:              p.OpenPrAsDraft,
		RemediationTimeoutSeconds:  p.RemediationTimeoutSeconds,
		LastEvaluatedAt:            p.LastEvaluatedAt,
		LastPullError:              p.LastPullError,
		LastPullAttemptAt:          p.LastPullAttemptAt,
		CreatedAt:                  p.CreatedAt,
		GroupName:                  groupName,
	}
}

func (s *Server) handleListProjects(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := principalFromContext(ctx)
	rows, err := s.store.Queries.ListProjectsWithGroup(ctx)
	if err != nil {
		s.logger.Error("list projects", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list projects")
		return
	}

	findingCountsRows, err := s.store.Queries.CountFindingsByProject(ctx)
	if err != nil {
		s.logger.Error("count findings", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list projects")
		return
	}
	findingCounts := make(map[uuid.UUID]int, len(findingCountsRows))
	for _, row := range findingCountsRows {
		findingCounts[row.ProjectID] = int(row.Total)
	}

	items := make([]projectListItemDTO, 0, len(rows))
	for _, row := range rows {
		if !p.CanReadProject(row.OrganizationID, row.GroupID, row.ID) {
			continue
		}
		patterns := row.PrivatePackagePatterns
		if patterns == nil {
			patterns = []string{}
		}
		dto := projectDTO{
			ID:                         row.ID,
			OrganizationID:             row.OrganizationID,
			GroupID:                    row.GroupID,
			Name:                       row.Name,
			CollectionMode:             row.CollectionMode,
			ScanIntervalHours:          row.ScanIntervalHours,
			StaleAfterDays:             row.StaleAfterDays,
			PrivatePackagePatterns:     patterns,
			RepoRef:                    row.RepoRef,
			GitCredentialID:            row.GitCredentialID,
			RemediationGitCredentialID: row.RemediationGitCredentialID,
			DefaultAgentProfileID:      row.DefaultAgentProfileID,
			DefaultBaseBranch:          row.DefaultBaseBranch,
			BranchPrefix:               row.BranchPrefix,
			OpenPrAsDraft:              row.OpenPrAsDraft,
			RemediationTimeoutSeconds:  row.RemediationTimeoutSeconds,
			LastEvaluatedAt:            row.LastEvaluatedAt,
			LastPullError:              row.LastPullError,
			LastPullAttemptAt:          row.LastPullAttemptAt,
			CreatedAt:                  row.CreatedAt,
			GroupName:                  row.GroupName,
		}

		var latestSnap *snapshotSummaryDTO
		ecosystems := []string{}
		componentsCount := 0

		snap, err := s.store.Queries.GetLatestSnapshotByProject(ctx, row.ID)
		if err == nil {
			latestSnap = &snapshotSummaryDTO{
				ID:         snap.ID,
				CommitSha:  snap.CommitSha,
				ReceivedAt: snap.ReceivedAt,
			}
			ecoCounts, err := s.store.Queries.ListSnapshotEcosystemCounts(ctx, snap.ID)
			if err == nil {
				for _, ec := range ecoCounts {
					componentsCount += int(ec.Count)
					ecosystems = append(ecosystems, ec.Ecosystem)
				}
			}
		} else if !errors.Is(err, pgx.ErrNoRows) {
			s.logger.Error("get latest snapshot", "projectId", row.ID, "error", err)
		}

		items = append(items, projectListItemDTO{
			projectDTO:      dto,
			Ecosystems:      ecosystems,
			ComponentsCount: componentsCount,
			LatestSnapshot:  latestSnap,
			TotalFindings:   findingCounts[row.ID],
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{"projects": items})
}

func validScanInterval(v int32) bool {
	return v == 6 || v == 12 || v == 24
}

func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFromContext(r.Context())
	if !p.IsMaintainerSomewhere() {
		writeError(w, http.StatusForbidden, "No permission to create projects")
		return
	}
	var body struct {
		Name                   string   `json:"name"`
		RepoRef                *string  `json:"repoRef"`
		GitCredentialID        *string  `json:"gitCredentialId"`
		CollectionMode         *string  `json:"collectionMode"`
		ScanIntervalHours      *int32   `json:"scanIntervalHours"`
		StaleAfterDays         *int32   `json:"staleAfterDays"`
		PrivatePackagePatterns []string `json:"privatePackagePatterns"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}

	if len(body.Name) < 1 || len(body.Name) > 120 {
		writeError(w, http.StatusBadRequest, "Invalid payload: name must be between 1 and 120 characters")
		return
	}
	if body.RepoRef != nil && len(*body.RepoRef) > 200 {
		writeError(w, http.StatusBadRequest, "Invalid payload: repoRef exceeds 200 characters")
		return
	}

	mode := sqlc.CollectionModePush
	if body.CollectionMode != nil {
		if *body.CollectionMode != "push" && *body.CollectionMode != "pull" {
			writeError(w, http.StatusBadRequest, "Invalid payload: collectionMode must be push or pull")
			return
		}
		mode = sqlc.CollectionMode(*body.CollectionMode)
	}
	if mode == sqlc.CollectionModePull {
		if _, ok := pull.ResolveRepoURL(body.RepoRef); !ok {
			writeError(w, http.StatusBadRequest, "Pull mode requires a repository as owner/repo (GitHub) or an https URL")
			return
		}
	}

	interval := int32(12)
	if body.ScanIntervalHours != nil {
		if !validScanInterval(*body.ScanIntervalHours) {
			writeError(w, http.StatusBadRequest, "Invalid payload: scanIntervalHours must be 6, 12, or 24")
			return
		}
		interval = *body.ScanIntervalHours
	}

	stale := int32(14)
	if body.StaleAfterDays != nil {
		if *body.StaleAfterDays < 1 || *body.StaleAfterDays > 365 {
			writeError(w, http.StatusBadRequest, "Invalid payload: staleAfterDays must be between 1 and 365")
			return
		}
		stale = *body.StaleAfterDays
	}

	patterns := body.PrivatePackagePatterns
	if patterns == nil {
		patterns = []string{}
	}

	ctx := r.Context()
	orgID, err := s.resolveOrganizationID(ctx)
	if err != nil {
		s.logger.Error("resolve organization", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to create project")
		return
	}
	defaultGroup, err := s.resolveDefaultGroupForOrg(ctx, orgID)
	if err != nil {
		s.logger.Error("resolve default group", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to create project")
		return
	}

	var gitCredentialID *uuid.UUID
	if body.GitCredentialID != nil && strings.TrimSpace(*body.GitCredentialID) != "" {
		cid, err := uuid.Parse(strings.TrimSpace(*body.GitCredentialID))
		if err != nil {
			writeError(w, http.StatusBadRequest, "Invalid Git credential")
			return
		}
		if _, err := s.store.Queries.GetGitCredentialByIDAndOrg(ctx, sqlc.GetGitCredentialByIDAndOrgParams{
			ID:             cid,
			OrganizationID: orgID,
		}); errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusBadRequest, "Git credential not found")
			return
		} else if err != nil {
			s.logger.Error("get git credential", "error", err)
			writeError(w, http.StatusInternalServerError, "Failed to create project")
			return
		}
		gitCredentialID = &cid
	}

	if mode == sqlc.CollectionModePull && s.pull != nil {
		if err := s.pull.CheckRepoAccess(ctx, body.RepoRef, gitCredentialID); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	created, err := s.store.Queries.CreateProject(ctx, sqlc.CreateProjectParams{
		OrganizationID:         orgID,
		GroupID:                defaultGroup.ID,
		Name:                   body.Name,
		RepoRef:                body.RepoRef,
		GitCredentialID:        gitCredentialID,
		ScanIntervalHours:      interval,
		StaleAfterDays:         &stale,
		PrivatePackagePatterns: patterns,
		CollectionMode:         mode,
	})
	if err != nil {
		s.logger.Error("create project", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to create project")
		return
	}

	// In pull mode Warden clones the repository and never receives uploads; a token can be generated later when switching to push
	if mode == sqlc.CollectionModePull {
		writeJSON(w, http.StatusCreated, map[string]any{
			"project":     toProjectDTO(created, defaultGroup.Name),
			"ingestToken": nil,
		})
		return
	}

	rawToken, prefix, hash, err := crypto.GenerateIngestToken()
	if err != nil {
		s.logger.Error("generate token", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to generate ingest token")
		return
	}
	tokenRec, err := s.store.Queries.CreateIngestToken(ctx, sqlc.CreateIngestTokenParams{
		ProjectID:   created.ID,
		Name:        "default",
		TokenPrefix: prefix,
		TokenHash:   hash,
	})
	if err != nil {
		s.logger.Error("save token", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to generate ingest token")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"project": toProjectDTO(created, defaultGroup.Name),
		"ingestToken": map[string]any{
			"id":          tokenRec.ID,
			"name":        tokenRec.Name,
			"tokenPrefix": tokenRec.TokenPrefix,
			"token":       rawToken,
		},
	})
}

func (s *Server) handleGetProject(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	}
	ctx := r.Context()

	proj, err := s.store.Queries.GetProjectByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	}
	if err != nil {
		s.logger.Error("get project", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to load project")
		return
	}
	if p, ok := principalFromContext(ctx); ok && !p.CanReadProject(proj.OrganizationID, proj.GroupID, proj.ID) {
		writeError(w, http.StatusForbidden, "No permission to access this project")
		return
	}

	tokensRows, err := s.store.Queries.ListProjectTokens(ctx, id)
	if err != nil {
		s.logger.Error("list tokens", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to load project")
		return
	}
	tokens := make([]projectTokenDTO, 0, len(tokensRows))
	for _, t := range tokensRows {
		tokens = append(tokens, projectTokenDTO{
			ID:          t.ID,
			Name:        t.Name,
			TokenPrefix: t.TokenPrefix,
			LastUsedAt:  t.LastUsedAt,
			RevokedAt:   t.RevokedAt,
			CreatedAt:   t.CreatedAt,
		})
	}

	var latestSnap *snapshotDTO
	if snap, err := s.store.Queries.GetLatestSnapshotByProject(ctx, id); err == nil {
		latestSnap = &snapshotDTO{
			ID:             snap.ID,
			OrganizationID: snap.OrganizationID,
			ProjectID:      snap.ProjectID,
			CommitSha:      snap.CommitSha,
			ContentHash:    snap.ContentHash,
			Source:         snap.Source,
			ReceivedAt:     snap.ReceivedAt,
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"project":        toProjectDTO(proj, ""),
		"latestSnapshot": latestSnap,
		"tokens":         tokens,
	})
}

type optionalNullableString struct {
	Set   bool
	Value *string
}

func (o *optionalNullableString) UnmarshalJSON(data []byte) error {
	o.Set = true
	if string(data) == "null" {
		o.Value = nil
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	o.Value = &s
	return nil
}

type optionalNullableInt32 struct {
	Set   bool
	Value *int32
}

func (o *optionalNullableInt32) UnmarshalJSON(data []byte) error {
	o.Set = true
	if string(data) == "null" {
		o.Value = nil
		return nil
	}
	var v int32
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	o.Value = &v
	return nil
}

func (s *Server) handleUpdateProject(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	}

	var body struct {
		Name                       *string                `json:"name"`
		RepoRef                    optionalNullableString `json:"repoRef"`
		GitCredentialID            optionalNullableString `json:"gitCredentialId"`
		RemediationGitCredentialID optionalNullableString `json:"remediationGitCredentialId"`
		DefaultAgentProfileID      optionalNullableString `json:"defaultAgentProfileId"`
		DefaultBaseBranch          optionalNullableString `json:"defaultBaseBranch"`
		BranchPrefix               *string                `json:"branchPrefix"`
		OpenPrAsDraft              *bool                  `json:"openPrAsDraft"`
		RemediationTimeoutSeconds  optionalNullableInt32  `json:"remediationTimeoutSeconds"`
		CollectionMode             *string                `json:"collectionMode"`
		ScanIntervalHours          *int32                 `json:"scanIntervalHours"`
		StaleAfterDays             *int32                 `json:"staleAfterDays"`
		PrivatePackagePatterns     *[]string              `json:"privatePackagePatterns"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}

	ctx := r.Context()
	current, err := s.store.Queries.GetProjectByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	}
	if err != nil {
		s.logger.Error("get project", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update project")
		return
	}
	if p, ok := principalFromContext(ctx); ok && !p.CanMaintainProject(current.OrganizationID, current.GroupID, current.ID) {
		writeError(w, http.StatusForbidden, "No permission to edit this project")
		return
	}

	name := current.Name
	if body.Name != nil {
		if len(*body.Name) < 1 || len(*body.Name) > 120 {
			writeError(w, http.StatusBadRequest, "Invalid payload")
			return
		}
		name = *body.Name
	}

	repoRef := current.RepoRef
	if body.RepoRef.Set {
		if body.RepoRef.Value != nil && len(*body.RepoRef.Value) > 200 {
			writeError(w, http.StatusBadRequest, "Invalid payload")
			return
		}
		repoRef = body.RepoRef.Value
	}

	gitCredentialID := current.GitCredentialID
	if body.GitCredentialID.Set {
		if body.GitCredentialID.Value == nil || strings.TrimSpace(*body.GitCredentialID.Value) == "" {
			gitCredentialID = nil
		} else {
			cid, err := uuid.Parse(strings.TrimSpace(*body.GitCredentialID.Value))
			if err != nil {
				writeError(w, http.StatusBadRequest, "Invalid Git credential")
				return
			}
			if _, err := s.store.Queries.GetGitCredentialByIDAndOrg(ctx, sqlc.GetGitCredentialByIDAndOrgParams{
				ID:             cid,
				OrganizationID: current.OrganizationID,
			}); errors.Is(err, pgx.ErrNoRows) {
				writeError(w, http.StatusBadRequest, "Git credential not found")
				return
			} else if err != nil {
				s.logger.Error("get git credential", "error", err)
				writeError(w, http.StatusInternalServerError, "Failed to update project")
				return
			}
			gitCredentialID = &cid
		}
	}

	mode := current.CollectionMode
	if body.CollectionMode != nil {
		if *body.CollectionMode != "push" && *body.CollectionMode != "pull" {
			writeError(w, http.StatusBadRequest, "Invalid payload")
			return
		}
		mode = sqlc.CollectionMode(*body.CollectionMode)
	}

	interval := current.ScanIntervalHours
	if body.ScanIntervalHours != nil {
		if !validScanInterval(*body.ScanIntervalHours) {
			writeError(w, http.StatusBadRequest, "Invalid payload")
			return
		}
		interval = *body.ScanIntervalHours
	}

	stale := current.StaleAfterDays
	if body.StaleAfterDays != nil {
		if *body.StaleAfterDays < 1 || *body.StaleAfterDays > 365 {
			writeError(w, http.StatusBadRequest, "Invalid payload")
			return
		}
		v := *body.StaleAfterDays
		stale = &v
	}

	patterns := current.PrivatePackagePatterns
	if body.PrivatePackagePatterns != nil {
		patterns = *body.PrivatePackagePatterns
	}
	if patterns == nil {
		patterns = []string{}
	}

	if mode == sqlc.CollectionModePull {
		if _, ok := pull.ResolveRepoURL(repoRef); !ok {
			writeError(w, http.StatusBadRequest, "Pull mode requires a repository as owner/repo (GitHub) or an https URL")
			return
		}
	}

	pullTargetChanged := mode != current.CollectionMode ||
		!equalStringPtr(repoRef, current.RepoRef) ||
		!equalUUIDPtr(gitCredentialID, current.GitCredentialID)

	if mode == sqlc.CollectionModePull && pullTargetChanged && s.pull != nil {
		if err := s.pull.CheckRepoAccess(ctx, repoRef, gitCredentialID); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	remediationGitCredentialID := current.RemediationGitCredentialID
	if body.RemediationGitCredentialID.Set {
		if body.RemediationGitCredentialID.Value == nil || strings.TrimSpace(*body.RemediationGitCredentialID.Value) == "" {
			remediationGitCredentialID = nil
		} else {
			cid, err := uuid.Parse(strings.TrimSpace(*body.RemediationGitCredentialID.Value))
			if err != nil {
				writeError(w, http.StatusBadRequest, "Invalid remediation Git credential")
				return
			}
			cred, err := s.store.Queries.GetGitCredentialByIDAndOrg(ctx, sqlc.GetGitCredentialByIDAndOrgParams{
				ID:             cid,
				OrganizationID: current.OrganizationID,
			})
			if errors.Is(err, pgx.ErrNoRows) {
				writeError(w, http.StatusBadRequest, "Remediation Git credential not found")
				return
			}
			if err != nil {
				s.logger.Error("get remediation git credential", "error", err)
				writeError(w, http.StatusInternalServerError, "Failed to update project")
				return
			}
			if cred.AccessScope != sqlc.GitAccessScopeReadWrite {
				writeError(w, http.StatusBadRequest, "Remediation Git credential must have read_write access scope")
				return
			}
			remediationGitCredentialID = &cid
		}
	}

	defaultAgentProfileID := current.DefaultAgentProfileID
	if body.DefaultAgentProfileID.Set {
		if body.DefaultAgentProfileID.Value == nil || strings.TrimSpace(*body.DefaultAgentProfileID.Value) == "" {
			defaultAgentProfileID = nil
		} else {
			aid, err := uuid.Parse(strings.TrimSpace(*body.DefaultAgentProfileID.Value))
			if err != nil {
				writeError(w, http.StatusBadRequest, "Invalid coding agent profile")
				return
			}
			if _, err := s.store.Queries.GetAgentProfileByIDAndOrg(ctx, sqlc.GetAgentProfileByIDAndOrgParams{
				ID:             aid,
				OrganizationID: current.OrganizationID,
			}); errors.Is(err, pgx.ErrNoRows) {
				writeError(w, http.StatusBadRequest, "Coding agent profile not found")
				return
			} else if err != nil {
				s.logger.Error("get agent profile", "error", err)
				writeError(w, http.StatusInternalServerError, "Failed to update project")
				return
			}
			defaultAgentProfileID = &aid
		}
	}

	defaultBaseBranch := current.DefaultBaseBranch
	if body.DefaultBaseBranch.Set {
		valid, ok := validateGitBranchName(body.DefaultBaseBranch.Value)
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid base branch name")
			return
		}
		defaultBaseBranch = valid
	}

	branchPrefix := current.BranchPrefix
	if body.BranchPrefix != nil {
		valid, ok := validateBranchPrefix(*body.BranchPrefix)
		if !ok {
			writeError(w, http.StatusBadRequest, "Invalid branch prefix")
			return
		}
		branchPrefix = valid
	}

	openPrAsDraft := current.OpenPrAsDraft
	if body.OpenPrAsDraft != nil {
		openPrAsDraft = *body.OpenPrAsDraft
	}

	remediationTimeout := current.RemediationTimeoutSeconds
	if body.RemediationTimeoutSeconds.Set {
		if v := body.RemediationTimeoutSeconds.Value; v != nil && !validateTimeoutSeconds(*v) {
			writeError(w, http.StatusBadRequest, "Agent timeout must be between 1 minute and 24 hours")
			return
		}
		remediationTimeout = body.RemediationTimeoutSeconds.Value
	}
	updated, err := s.store.Queries.UpdateProject(ctx, sqlc.UpdateProjectParams{
		ID:                         id,
		Name:                       name,
		RepoRef:                    repoRef,
		GitCredentialID:            gitCredentialID,
		CollectionMode:             mode,
		ScanIntervalHours:          interval,
		StaleAfterDays:             stale,
		PrivatePackagePatterns:     patterns,
		RemediationGitCredentialID: remediationGitCredentialID,
		DefaultAgentProfileID:      defaultAgentProfileID,
		DefaultBaseBranch:          defaultBaseBranch,
		BranchPrefix:               branchPrefix,
		OpenPrAsDraft:              openPrAsDraft,
		RemediationTimeoutSeconds:  remediationTimeout,
	})
	if err != nil {
		s.logger.Error("update project", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to update project")
		return
	}

	if mode == sqlc.CollectionModePush && (updated.LastPullError != nil || updated.LastPullAttemptAt != nil) {
		if err := s.store.Queries.RecordProjectPullResult(ctx, sqlc.RecordProjectPullResultParams{
			ID:                id,
			LastPullError:     nil,
			LastPullAttemptAt: nil,
		}); err == nil {
			updated.LastPullError = nil
			updated.LastPullAttemptAt = nil
		}
	} else if mode == sqlc.CollectionModePull && pullTargetChanged && updated.LastPullError != nil {
		if err := s.store.Queries.ClearProjectPullError(ctx, id); err == nil {
			updated.LastPullError = nil
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{"project": toProjectDTO(updated, "")})
}

func equalStringPtr(a, b *string) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func equalUUIDPtr(a, b *uuid.UUID) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func (s *Server) handleCollectProject(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	}
	ctx := r.Context()

	proj, err := s.store.Queries.GetProjectByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	}
	if err != nil {
		s.logger.Error("get project for collection", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to load project")
		return
	}
	if p, ok := principalFromContext(ctx); ok && !p.CanMaintainProject(proj.OrganizationID, proj.GroupID, proj.ID) {
		writeError(w, http.StatusForbidden, "No permission to collect this project")
		return
	}
	if proj.CollectionMode != sqlc.CollectionModePull {
		writeError(w, http.StatusConflict, "The project is not in pull mode")
		return
	}

	collected := s.pull.CollectProject(ctx, proj)
	if !collected.OK {
		writeError(w, http.StatusBadGateway, collected.Error)
		return
	}

	if !collected.Result.Deduplicated {
		s.NotifyUpdate(proj.OrganizationID, "inventory_ingested", &proj.ID)
	}

	resp := map[string]any{
		"commitSha":    collected.CommitSHA,
		"deduplicated": collected.Result.Deduplicated,
		"snapshotId":   collected.Result.SnapshotID,
	}
	if collected.Result.ProjectID != nil {
		resp["projectId"] = collected.Result.ProjectID
	}
	if collected.Result.ComponentsCount != nil {
		resp["componentsCount"] = *collected.Result.ComponentsCount
	}
	if collected.Result.Evaluation != nil {
		resp["evaluation"] = collected.Result.Evaluation
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleListProjectDependencies(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	}
	ctx := r.Context()

	if proj, err := s.store.Queries.GetProjectByID(ctx, id); errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	} else if err != nil {
		s.logger.Error("get project", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to load project")
		return
	} else if p, ok := principalFromContext(ctx); ok && !p.CanReadProject(proj.OrganizationID, proj.GroupID, proj.ID) {
		writeError(w, http.StatusForbidden, "No permission to access this project")
		return
	}

	latestSnap, err := s.store.Queries.GetLatestSnapshotByProject(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusOK, map[string]any{
			"commitSha":    nil,
			"receivedAt":   nil,
			"total":        0,
			"dependencies": []any{},
		})
		return
	}
	if err != nil {
		s.logger.Error("get snapshot", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list dependencies")
		return
	}

	comps, err := s.store.Queries.ListSnapshotComponentsWithPackage(ctx, latestSnap.ID)
	if err != nil {
		s.logger.Error("list components", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list dependencies")
		return
	}

	activePkgIDs, err := s.store.Queries.ListActiveFindingPackageIDsByProject(ctx, id)
	if err != nil {
		s.logger.Error("list active findings", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to list dependencies")
		return
	}
	affected := make(map[uuid.UUID]struct{}, len(activePkgIDs))
	for _, pid := range activePkgIDs {
		affected[pid] = struct{}{}
	}

	type depDTO struct {
		PURL         string  `json:"purl"`
		Ecosystem    string  `json:"ecosystem"`
		Name         string  `json:"name"`
		Version      string  `json:"version"`
		IsDirect     bool    `json:"isDirect"`
		IsDev        bool    `json:"isDev"`
		ManifestPath string  `json:"manifestPath"`
		IntroducedBy *string `json:"introducedBy"`
		Affected     bool    `json:"affected"`
	}

	deps := make([]depDTO, 0, len(comps))
	for _, c := range comps {
		_, isAff := affected[c.PackageVersionID]
		deps = append(deps, depDTO{
			PURL:         c.Purl,
			Ecosystem:    c.Ecosystem,
			Name:         c.Name,
			Version:      c.Version,
			IsDirect:     c.IsDirect,
			IsDev:        c.IsDev,
			ManifestPath: c.ManifestPath,
			IntroducedBy: c.IntroducedBy,
			Affected:     isAff,
		})
	}

	slices.SortFunc(deps, func(a, b depDTO) int {
		if a.Affected != b.Affected {
			if a.Affected {
				return -1
			}
			return 1
		}
		if a.IsDirect != b.IsDirect {
			if a.IsDirect {
				return -1
			}
			return 1
		}
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"commitSha":    latestSnap.CommitSha,
		"receivedAt":   latestSnap.ReceivedAt,
		"total":        len(deps),
		"dependencies": deps,
	})
}

func (s *Server) handleCreateProjectToken(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	}
	ctx := r.Context()

	if proj, err := s.store.Queries.GetProjectByID(ctx, id); errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Project not found")
		return
	} else if err != nil {
		s.logger.Error("get project", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to create token")
		return
	} else if p, ok := principalFromContext(ctx); ok && !p.CanMaintainProject(proj.OrganizationID, proj.GroupID, proj.ID) {
		writeError(w, http.StatusForbidden, "No permission to manage tokens for this project")
		return
	}

	var body struct {
		Name *string `json:"name"`
	}
	if err := decodeJSON(r, &body, true); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid payload")
		return
	}
	name := "ci"
	if body.Name != nil {
		if len(*body.Name) < 1 || len(*body.Name) > 80 {
			writeError(w, http.StatusBadRequest, "Invalid payload")
			return
		}
		name = *body.Name
	}

	rawToken, prefix, hash, err := crypto.GenerateIngestToken()
	if err != nil {
		s.logger.Error("generate token", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to generate ingest token")
		return
	}
	rec, err := s.store.Queries.CreateIngestToken(ctx, sqlc.CreateIngestTokenParams{
		ProjectID:   id,
		Name:        name,
		TokenPrefix: prefix,
		TokenHash:   hash,
	})
	if err != nil {
		s.logger.Error("save token", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to generate ingest token")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"id":          rec.ID,
		"name":        rec.Name,
		"tokenPrefix": rec.TokenPrefix,
		"token":       rawToken,
	})
}

func (s *Server) handleRevokeProjectToken(w http.ResponseWriter, r *http.Request) {
	projectID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Token not found")
		return
	}
	tokenID, err := uuid.Parse(r.PathValue("tokenId"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Token not found")
		return
	}

	ctx := r.Context()
	if proj, err := s.store.Queries.GetProjectByID(ctx, projectID); errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Token not found")
		return
	} else if err != nil {
		s.logger.Error("get project", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to revoke token")
		return
	} else if p, ok := principalFromContext(ctx); ok && !p.CanMaintainProject(proj.OrganizationID, proj.GroupID, proj.ID) {
		writeError(w, http.StatusForbidden, "No permission to revoke tokens for this project")
		return
	}

	now := time.Now().UTC()
	revokedID, err := s.store.Queries.RevokeIngestToken(ctx, sqlc.RevokeIngestTokenParams{
		ID:        tokenID,
		RevokedAt: &now,
		ProjectID: projectID,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Token not found")
		return
	}
	if err != nil {
		s.logger.Error("revoke token", "error", err)
		writeError(w, http.StatusInternalServerError, "Failed to revoke token")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "id": revokedID})
}
