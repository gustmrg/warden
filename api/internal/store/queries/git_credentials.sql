-- name: ListGitCredentialsByOrg :many
SELECT
    gc.id,
    gc.organization_id,
    gc.provider,
    gc.kind,
    gc.name,
    gc.access_scope,
    gc.token_hint,
    gc.github_app_id,
    gc.github_installation_id,
    gc.github_bot_login,
    gc.created_at,
    gc.updated_at,
    COUNT(DISTINCT p.id)::bigint AS project_count
FROM git_credential gc
LEFT JOIN project p
    ON p.git_credential_id = gc.id
    OR p.remediation_git_credential_id = gc.id
WHERE gc.organization_id = $1
GROUP BY gc.id
ORDER BY gc.name ASC;

-- name: GetGitCredentialByID :one
SELECT
    id, organization_id, provider, kind, name, access_scope, token_encrypted, token_hint,
    github_app_id, github_installation_id, github_bot_login, github_bot_user_id,
    created_at, updated_at
FROM git_credential
WHERE id = $1
LIMIT 1;

-- name: GetGitCredentialByIDAndOrg :one
SELECT
    id, organization_id, provider, kind, name, access_scope, token_encrypted, token_hint,
    github_app_id, github_installation_id, github_bot_login, github_bot_user_id,
    created_at, updated_at
FROM git_credential
WHERE id = $1 AND organization_id = $2
LIMIT 1;

-- name: CreateGitCredential :one
INSERT INTO git_credential (
    organization_id, provider, kind, name, access_scope, token_encrypted, token_hint,
    github_app_id, github_installation_id, github_bot_login, github_bot_user_id
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
RETURNING *;

-- name: UpdateGitCredential :one
UPDATE git_credential
SET
    name = $2,
    access_scope = $3,
    token_encrypted = $4,
    token_hint = $5,
    github_installation_id = $6,
    github_bot_login = $7,
    github_bot_user_id = $8,
    updated_at = now()
WHERE id = $1
RETURNING *;

-- name: CountProjectsUsingGitCredential :one
SELECT COUNT(*)::bigint
FROM project
WHERE git_credential_id = $1 OR remediation_git_credential_id = $1;

-- name: CountProjectsUsingRemediationGitCredential :one
SELECT COUNT(*)::bigint
FROM project
WHERE remediation_git_credential_id = $1;

-- name: DeleteGitCredential :one
DELETE FROM git_credential
WHERE id = $1
RETURNING id;
