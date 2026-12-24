-- name: GetFirstOrganization :one
SELECT id, name, default_sla_days_json, created_at
FROM organization
LIMIT 1;

-- name: CreateOrganization :one
INSERT INTO organization (name)
VALUES ($1)
RETURNING id, name, default_sla_days_json, created_at;

-- name: GetOrganizationByID :one
SELECT id, name, default_sla_days_json, created_at
FROM organization
WHERE id = $1
LIMIT 1;

-- name: GetFirstClientGroup :one
SELECT id, organization_id, name, sla_days_override_json, created_at
FROM client_group
LIMIT 1;

-- name: CreateClientGroup :one
INSERT INTO client_group (organization_id, name)
VALUES ($1, $2)
RETURNING id, organization_id, name, sla_days_override_json, created_at;

-- name: GetFirstClientGroupByOrg :one
SELECT id, organization_id, name, sla_days_override_json, created_at
FROM client_group
WHERE organization_id = $1
ORDER BY created_at ASC
LIMIT 1;

-- name: ListClientGroupsByOrg :many
SELECT id, organization_id, name, sla_days_override_json, created_at
FROM client_group
WHERE organization_id = $1
ORDER BY created_at ASC;
