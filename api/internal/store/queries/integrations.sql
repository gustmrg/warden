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
-- Matching the ciphertext that was read keeps a stale update from pairing a new credential with an old host.
UPDATE integration_connection
SET
    name = sqlc.arg(name),
    base_url = sqlc.arg(base_url),
    config_json = sqlc.arg(config_json),
    write_enabled = sqlc.arg(write_enabled),
    updated_at = now()
WHERE id = sqlc.arg(id)
  AND organization_id = sqlc.arg(organization_id)
  AND credentials_encrypted = sqlc.arg(credentials_encrypted)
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
-- Matching the ciphertext that was read keeps a credential meant for one host from landing on another.
UPDATE integration_connection
SET
    auth_kind = sqlc.arg(auth_kind),
    credentials_encrypted = sqlc.arg(credentials_encrypted),
    token_hint = sqlc.arg(token_hint),
    status = 'active',
    last_tested_at = NULL,
    last_error = NULL,
    revoked_at = NULL,
    updated_at = now()
WHERE id = sqlc.arg(id)
  AND organization_id = sqlc.arg(organization_id)
  AND credentials_encrypted = sqlc.arg(previous_credentials_encrypted)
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
-- The ciphertext has a random nonce, so matching it drops results started before a rotate or revoke.
UPDATE integration_connection
SET
    status = sqlc.arg(status),
    last_tested_at = sqlc.arg(last_tested_at),
    last_error = sqlc.arg(last_error),
    updated_at = now()
WHERE id = sqlc.arg(id)
  AND organization_id = sqlc.arg(organization_id)
  AND status <> 'revoked'
  AND credentials_encrypted = sqlc.arg(credentials_encrypted)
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
-- The ciphertext has a random nonce, so matching it drops results started before a rotate or revoke.
UPDATE integration_connection
SET
    status = sqlc.arg(status),
    last_synced_at = sqlc.arg(last_synced_at),
    last_error = sqlc.arg(last_error),
    updated_at = now()
WHERE id = sqlc.arg(id)
  AND organization_id = sqlc.arg(organization_id)
  AND status <> 'revoked'
  AND credentials_encrypted = sqlc.arg(credentials_encrypted)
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
