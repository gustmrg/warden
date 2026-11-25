-- name: CreateIngestToken :one
INSERT INTO ingest_token (project_id, name, token_prefix, token_hash)
VALUES ($1, $2, $3, $4)
RETURNING id, project_id, name, token_prefix, token_hash, expires_at, revoked_at, last_used_at, created_at;

-- name: ListProjectTokens :many
SELECT id, name, token_prefix, last_used_at, revoked_at, created_at
FROM ingest_token
WHERE project_id = $1
ORDER BY created_at DESC;

-- name: GetActiveTokenWithProject :one
SELECT
    t.id AS token_id,
    t.project_id,
    t.name AS token_name,
    t.token_prefix,
    t.expires_at,
    p.organization_id,
    p.name AS project_name
FROM ingest_token t
INNER JOIN project p ON p.id = t.project_id
WHERE t.token_hash = $1 AND t.revoked_at IS NULL
LIMIT 1;

-- name: TouchIngestTokenUsed :exec
UPDATE ingest_token
SET last_used_at = $2
WHERE id = $1;

-- name: RevokeIngestToken :one
UPDATE ingest_token
SET revoked_at = $2
WHERE id = $1 AND project_id = $3
RETURNING id;
