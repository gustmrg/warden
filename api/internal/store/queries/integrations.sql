-- name: ListIntegrationConnectionsByOrg :many
SELECT
    id,
    organization_id,
    provider,
    auth_kind,
    name,
    base_url,
    token_hint,
    config_json,
    write_enabled,
    status,
    last_tested_at,
    last_synced_at,
    last_error,
    revoked_at,
    created_at,
    updated_at
FROM integration_connection
WHERE organization_id = $1
ORDER BY name ASC;

-- name: GetIntegrationConnectionByIDAndOrg :one
SELECT
    id,
    organization_id,
    provider,
    auth_kind,
    name,
    base_url,
    credentials_encrypted,
    token_hint,
    config_json,
    write_enabled,
    status,
    last_tested_at,
    last_synced_at,
    last_error,
    revoked_at,
    created_at,
    updated_at
FROM integration_connection
WHERE id = $1 AND organization_id = $2
LIMIT 1;

-- name: CreateIntegrationConnection :one
INSERT INTO integration_connection (
    organization_id,
    provider,
    auth_kind,
    name,
    base_url,
    credentials_encrypted,
    token_hint,
    config_json,
    write_enabled,
    status
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
RETURNING
    id,
    organization_id,
    provider,
    auth_kind,
    name,
    base_url,
    token_hint,
    config_json,
    write_enabled,
    status,
    last_tested_at,
    last_synced_at,
    last_error,
    revoked_at,
    created_at,
    updated_at;

-- name: UpdateIntegrationConnection :one
UPDATE integration_connection
SET
    name = $3,
    base_url = $4,
    config_json = $5,
    write_enabled = $6,
    updated_at = now()
WHERE id = $1 AND organization_id = $2
RETURNING
    id,
    organization_id,
    provider,
    auth_kind,
    name,
    base_url,
    token_hint,
    config_json,
    write_enabled,
    status,
    last_tested_at,
    last_synced_at,
    last_error,
    revoked_at,
    created_at,
    updated_at;

-- name: RotateIntegrationConnectionCredentials :one
UPDATE integration_connection
SET
    auth_kind = $3,
    credentials_encrypted = $4,
    token_hint = $5,
    status = 'active',
    last_error = NULL,
    revoked_at = NULL,
    updated_at = now()
WHERE id = $1 AND organization_id = $2
RETURNING
    id,
    organization_id,
    provider,
    auth_kind,
    name,
    base_url,
    token_hint,
    config_json,
    write_enabled,
    status,
    last_tested_at,
    last_synced_at,
    last_error,
    revoked_at,
    created_at,
    updated_at;

-- name: RevokeIntegrationConnection :one
UPDATE integration_connection
SET
    credentials_encrypted = '',
    token_hint = 'revoked',
    write_enabled = false,
    status = 'revoked',
    last_error = NULL,
    revoked_at = now(),
    updated_at = now()
WHERE id = $1 AND organization_id = $2
RETURNING
    id,
    organization_id,
    provider,
    auth_kind,
    name,
    base_url,
    token_hint,
    config_json,
    write_enabled,
    status,
    last_tested_at,
    last_synced_at,
    last_error,
    revoked_at,
    created_at,
    updated_at;

-- name: RecordIntegrationConnectionTestResult :one
UPDATE integration_connection
SET
    status = $3,
    last_tested_at = $4,
    last_error = $5,
    updated_at = now()
WHERE id = $1 AND organization_id = $2
RETURNING
    id,
    organization_id,
    provider,
    auth_kind,
    name,
    base_url,
    token_hint,
    config_json,
    write_enabled,
    status,
    last_tested_at,
    last_synced_at,
    last_error,
    revoked_at,
    created_at,
    updated_at;

-- name: RecordIntegrationConnectionSyncResult :one
UPDATE integration_connection
SET
    status = $3,
    last_synced_at = $4,
    last_error = $5,
    updated_at = now()
WHERE id = $1 AND organization_id = $2
RETURNING
    id,
    organization_id,
    provider,
    auth_kind,
    name,
    base_url,
    token_hint,
    config_json,
    write_enabled,
    status,
    last_tested_at,
    last_synced_at,
    last_error,
    revoked_at,
    created_at,
    updated_at;

-- name: DeleteIntegrationConnection :one
DELETE FROM integration_connection
WHERE id = $1 AND organization_id = $2
RETURNING id;
