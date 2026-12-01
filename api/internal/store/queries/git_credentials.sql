-- name: ListGitCredentialsByOrg :many
SELECT
    gc.id,
    gc.organization_id,
    gc.provider,
    gc.name,
    gc.access_scope,
    gc.token_hint,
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
    id, organization_id, provider, name, access_scope, token_encrypted, token_hint, created_at, updated_at
FROM git_credential
WHERE id = $1
LIMIT 1;

-- name: GetGitCredentialByIDAndOrg :one
SELECT
    id, organization_id, provider, name, access_scope, token_encrypted, token_hint, created_at, updated_at
FROM git_credential
WHERE id = $1 AND organization_id = $2
LIMIT 1;

-- name: CreateGitCredential :one
INSERT INTO git_credential (organization_id, provider, name, access_scope, token_encrypted, token_hint)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING id, organization_id, provider, name, access_scope, token_encrypted, token_hint, created_at, updated_at;

-- name: UpdateGitCredential :one
UPDATE git_credential
SET
    name = $2,
    access_scope = $3,
    token_encrypted = $4,
    token_hint = $5,
    updated_at = now()
WHERE id = $1
RETURNING id, organization_id, provider, name, access_scope, token_encrypted, token_hint, created_at, updated_at;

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
