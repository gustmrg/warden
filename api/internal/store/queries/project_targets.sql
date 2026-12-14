-- name: CreateProjectTarget :one
INSERT INTO project_target (
    organization_id, project_id, name, url, environment, scan_profile,
    enabled, schedule_enabled, openapi_url,
    auth_config_encrypted, auth_config_hint, verification_token
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
RETURNING *;

-- name: ListProjectTargetsByProject :many
SELECT *
FROM project_target
WHERE project_id = $1
ORDER BY created_at ASC;

-- name: ListScheduledProjectTargets :many
SELECT *
FROM project_target
WHERE enabled = true
  AND schedule_enabled = true
ORDER BY COALESCE(last_scanned_at, '1970-01-01'::timestamptz) ASC;

-- name: GetProjectTargetByID :one
SELECT *
FROM project_target
WHERE id = $1
LIMIT 1;

-- name: UpdateProjectTarget :one
UPDATE project_target
SET name = $2,
    url = $3,
    environment = $4,
    scan_profile = $5,
    enabled = $6,
    schedule_enabled = $7,
    openapi_url = $8,
    auth_config_encrypted = $9,
    auth_config_hint = $10,
    verification_token = $11,
    verification_method = $12,
    verified_at = $13,
    updated_at = now()
WHERE id = $1
RETURNING *;

-- name: MarkProjectTargetVerified :one
UPDATE project_target
SET verification_method = $2,
    verified_at = $3,
    updated_at = now()
WHERE id = $1
RETURNING *;

-- name: TouchProjectTargetScanned :exec
UPDATE project_target
SET last_scanned_at = $2,
    updated_at = now()
WHERE id = $1;

-- name: DeleteProjectTarget :exec
DELETE FROM project_target
WHERE id = $1;
