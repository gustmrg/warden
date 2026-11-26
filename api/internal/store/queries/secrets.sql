-- name: GetOrganizationSecretKey :one
SELECT secret_key_version, secret_key_created_at
FROM organization
WHERE id = $1
LIMIT 1;

-- name: RotateOrganizationSecretKey :one
UPDATE organization
SET secret_key_version = secret_key_version + 1,
    secret_key_created_at = now()
WHERE id = $1
RETURNING secret_key_version, secret_key_created_at;

-- name: UpsertSecretFinding :one
INSERT INTO secret_finding (
    organization_id, project_id, fingerprint, key_version, scanner, rule_id,
    description, file_path, line, commit_sha, branch, verified,
    first_seen_at, last_seen_at
)
VALUES (
    $1, $2, $3, $4, $5, $6,
    $7, $8, $9, $10, $11, $12,
    sqlc.arg(seen_at), sqlc.arg(seen_at)
)
ON CONFLICT (project_id, fingerprint) DO UPDATE
SET last_seen_at = EXCLUDED.last_seen_at,
    verified = COALESCE(EXCLUDED.verified, secret_finding.verified)
RETURNING id, status, (xmax = 0)::boolean AS inserted;

-- name: ListSecretFindings :many
SELECT
    sf.id, sf.project_id, sf.fingerprint, sf.key_version, sf.scanner, sf.rule_id,
    sf.description, sf.file_path, sf.line, sf.commit_sha, sf.branch, sf.verified,
    sf.status, sf.first_seen_at, sf.last_seen_at, sf.decided_by, sf.justification,
    sf.decided_at,
    p.name AS project_name
FROM secret_finding sf
INNER JOIN project p ON p.id = sf.project_id
WHERE (sqlc.narg(project_id)::uuid IS NULL OR sf.project_id = sqlc.narg(project_id))
  AND (sqlc.narg(status)::secret_status IS NULL OR sf.status = sqlc.narg(status))
ORDER BY (sf.status = 'open') DESC, (sf.verified IS TRUE) DESC, sf.first_seen_at DESC;

-- name: GetSecretFindingByID :one
SELECT
    sf.id, sf.organization_id, sf.project_id, sf.fingerprint, sf.key_version,
    sf.scanner, sf.rule_id, sf.description, sf.file_path, sf.line, sf.commit_sha,
    sf.branch, sf.verified, sf.status, sf.first_seen_at, sf.last_seen_at,
    sf.decided_by, sf.justification, sf.decided_at,
    p.name AS project_name,
    p.group_id
FROM secret_finding sf
INNER JOIN project p ON p.id = sf.project_id
WHERE sf.id = $1
LIMIT 1;

-- name: ListRelatedSecretFindings :many
SELECT
    sf.id, sf.project_id, sf.status, sf.first_seen_at,
    p.name AS project_name,
    p.group_id
FROM secret_finding sf
INNER JOIN project p ON p.id = sf.project_id
WHERE sf.organization_id = $1
  AND sf.fingerprint = $2
  AND sf.id <> $3
ORDER BY p.name ASC;

-- name: UpdateSecretFindingTriage :one
UPDATE secret_finding
SET status = $2,
    justification = $3,
    decided_by = $4,
    decided_at = $5
WHERE id = $1
RETURNING id, status, justification, decided_by, decided_at;

-- name: CreateSecretFindingEvent :exec
INSERT INTO secret_finding_event (
    organization_id, secret_finding_id, actor_user_id, event_type, from_status, to_status, note
)
VALUES ($1, $2, $3, $4, $5, $6, $7);

-- name: ListSecretFindingEvents :many
SELECT id, actor_user_id, event_type, from_status, to_status, note, created_at
FROM secret_finding_event
WHERE secret_finding_id = $1
ORDER BY created_at DESC;

-- name: ListSecretExceptionsByProject :many
SELECT id, organization_id, project_id, kind, value, note, created_by, created_at
FROM secret_exception
WHERE project_id = $1
ORDER BY created_at ASC;

-- name: UpsertSecretException :one
INSERT INTO secret_exception (organization_id, project_id, kind, value, note, created_by)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (project_id, kind, value) DO UPDATE
SET note = COALESCE(EXCLUDED.note, secret_exception.note)
RETURNING id, organization_id, project_id, kind, value, note, created_by, created_at;

-- name: DeleteSecretException :one
DELETE FROM secret_exception
WHERE id = $1 AND project_id = $2
RETURNING id;
