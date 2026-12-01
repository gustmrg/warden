-- name: ListAgentProfilesByOrg :many
SELECT
    ap.id,
    ap.organization_id,
    ap.name,
    ap.preset,
    ap.cli_binary,
    ap.model,
    ap.extra_args,
    ap.timeout_seconds,
    ap.is_default,
    ap.enabled,
    ap.created_at,
    ap.updated_at,
    COUNT(p.id)::bigint AS project_count
FROM agent_profile ap
LEFT JOIN project p ON p.default_agent_profile_id = ap.id
WHERE ap.organization_id = $1
GROUP BY ap.id
ORDER BY ap.is_default DESC, ap.name ASC;

-- name: GetAgentProfileByID :one
SELECT
    id, organization_id, name, preset, cli_binary, model, extra_args,
    timeout_seconds, is_default, enabled, created_at, updated_at
FROM agent_profile
WHERE id = $1
LIMIT 1;

-- name: GetAgentProfileByIDAndOrg :one
SELECT
    id, organization_id, name, preset, cli_binary, model, extra_args,
    timeout_seconds, is_default, enabled, created_at, updated_at
FROM agent_profile
WHERE id = $1 AND organization_id = $2
LIMIT 1;

-- name: GetDefaultAgentProfileByOrg :one
SELECT
    id, organization_id, name, preset, cli_binary, model, extra_args,
    timeout_seconds, is_default, enabled, created_at, updated_at
FROM agent_profile
WHERE organization_id = $1 AND is_default = true AND enabled = true
LIMIT 1;

-- name: ClearDefaultAgentProfileByOrg :exec
UPDATE agent_profile
SET is_default = false, updated_at = now()
WHERE organization_id = $1 AND is_default = true;

-- name: CreateAgentProfile :one
INSERT INTO agent_profile (
    organization_id, name, preset, cli_binary, model, extra_args,
    timeout_seconds, is_default, enabled
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
RETURNING
    id, organization_id, name, preset, cli_binary, model, extra_args,
    timeout_seconds, is_default, enabled, created_at, updated_at;

-- name: UpdateAgentProfile :one
UPDATE agent_profile
SET
    name = $2,
    preset = $3,
    cli_binary = $4,
    model = $5,
    extra_args = $6,
    timeout_seconds = $7,
    is_default = $8,
    enabled = $9,
    updated_at = now()
WHERE id = $1
RETURNING
    id, organization_id, name, preset, cli_binary, model, extra_args,
    timeout_seconds, is_default, enabled, created_at, updated_at;

-- name: CountProjectsUsingAgentProfile :one
SELECT COUNT(*)::bigint
FROM project
WHERE default_agent_profile_id = $1;

-- name: DeleteAgentProfile :one
DELETE FROM agent_profile
WHERE id = $1
RETURNING id;
