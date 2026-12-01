-- name: ListProjectsWithGroup :many
SELECT
    p.id,
    p.organization_id,
    p.group_id,
    p.name,
    p.collection_mode,
    p.scan_interval_hours,
    p.stale_after_days,
    p.private_package_patterns,
    p.repo_ref,
    p.last_evaluated_at,
    p.created_at,
    p.git_credential_id,
    p.last_pull_error,
    p.last_pull_attempt_at,
    p.remediation_git_credential_id,
    p.default_agent_profile_id,
    p.default_base_branch,
    p.branch_prefix,
    p.open_pr_as_draft,
    p.remediation_timeout_seconds,
    g.name AS group_name
FROM project p
INNER JOIN client_group g ON g.id = p.group_id
ORDER BY p.created_at DESC;

-- name: ListPullProjects :many
SELECT
    id, organization_id, group_id, name, collection_mode,
    scan_interval_hours, stale_after_days, private_package_patterns,
    repo_ref, last_evaluated_at, created_at, git_credential_id,
    last_pull_error, last_pull_attempt_at,
    remediation_git_credential_id, default_agent_profile_id,
    default_base_branch, branch_prefix, open_pr_as_draft, remediation_timeout_seconds
FROM project
WHERE collection_mode = 'pull' AND repo_ref IS NOT NULL;

-- name: ListProjectIDs :many
SELECT id FROM project;

-- name: GetProjectByID :one
SELECT
    id, organization_id, group_id, name, collection_mode,
    scan_interval_hours, stale_after_days, private_package_patterns,
    repo_ref, last_evaluated_at, created_at, git_credential_id,
    last_pull_error, last_pull_attempt_at,
    remediation_git_credential_id, default_agent_profile_id,
    default_base_branch, branch_prefix, open_pr_as_draft, remediation_timeout_seconds
FROM project
WHERE id = $1
LIMIT 1;

-- name: GetProjectByIDAndOrg :one
SELECT id
FROM project
WHERE id = $1 AND organization_id = $2
LIMIT 1;

-- name: LockProjectForUpdate :one
SELECT id
FROM project
WHERE id = $1
FOR UPDATE;

-- name: CreateProject :one
INSERT INTO project (
    organization_id, group_id, name, repo_ref, git_credential_id,
    scan_interval_hours, stale_after_days, private_package_patterns, collection_mode
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
RETURNING
    id, organization_id, group_id, name, collection_mode,
    scan_interval_hours, stale_after_days, private_package_patterns,
    repo_ref, last_evaluated_at, created_at, git_credential_id,
    last_pull_error, last_pull_attempt_at,
    remediation_git_credential_id, default_agent_profile_id,
    default_base_branch, branch_prefix, open_pr_as_draft, remediation_timeout_seconds;

-- name: UpdateProject :one
UPDATE project
SET
    name = $2,
    repo_ref = $3,
    git_credential_id = $4,
    collection_mode = $5,
    scan_interval_hours = $6,
    stale_after_days = $7,
    private_package_patterns = $8,
    remediation_git_credential_id = $9,
    default_agent_profile_id = $10,
    default_base_branch = $11,
    branch_prefix = $12,
    open_pr_as_draft = $13,
    remediation_timeout_seconds = $14
WHERE id = $1
RETURNING
    id, organization_id, group_id, name, collection_mode,
    scan_interval_hours, stale_after_days, private_package_patterns,
    repo_ref, last_evaluated_at, created_at, git_credential_id,
    last_pull_error, last_pull_attempt_at,
    remediation_git_credential_id, default_agent_profile_id,
    default_base_branch, branch_prefix, open_pr_as_draft, remediation_timeout_seconds;

-- name: TouchProjectEvaluated :exec
UPDATE project
SET last_evaluated_at = $2
WHERE id = $1;

-- name: RecordProjectPullResult :exec
UPDATE project
SET
    last_pull_error = $2,
    last_pull_attempt_at = $3
WHERE id = $1;

-- name: ClearProjectPullError :exec
UPDATE project
SET last_pull_error = NULL
WHERE id = $1;
