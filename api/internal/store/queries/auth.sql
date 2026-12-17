-- name: CountUsersByOrg :one
SELECT count(*)::int AS total
FROM app_user
WHERE organization_id = $1;

-- name: GetUserByID :one
SELECT id, organization_id, email, name, avatar_url, created_at, last_login_at
FROM app_user
WHERE id = $1
LIMIT 1;

-- name: GetUserByOrgAndEmail :one
SELECT id, organization_id, email, name, avatar_url, created_at, last_login_at
FROM app_user
WHERE organization_id = $1
  AND lower(email) = lower($2)
LIMIT 1;

-- name: GetUserByIdentity :one
SELECT u.id, u.organization_id, u.email, u.name, u.avatar_url, u.created_at, u.last_login_at
FROM app_user u
INNER JOIN user_identity ui ON ui.user_id = u.id
WHERE ui.provider = $1
  AND ui.provider_subject = $2
LIMIT 1;

-- name: ListUsersByOrg :many
SELECT id, organization_id, email, name, avatar_url, created_at, last_login_at
FROM app_user
WHERE organization_id = $1
ORDER BY created_at ASC;

-- name: CreateUser :one
INSERT INTO app_user (organization_id, email, name, avatar_url, last_login_at)
VALUES ($1, lower($2), $3, $4, $5)
RETURNING id, organization_id, email, name, avatar_url, created_at, last_login_at;

-- name: UpdateUserProfileOnLogin :one
UPDATE app_user
SET
    name = CASE WHEN sqlc.arg(name)::text <> '' THEN sqlc.arg(name)::text ELSE name END,
    avatar_url = COALESCE($2, avatar_url),
    last_login_at = $3
WHERE id = $1
RETURNING id, organization_id, email, name, avatar_url, created_at, last_login_at;

-- name: DeleteUser :one
DELETE FROM app_user
WHERE id = $1 AND organization_id = $2
RETURNING id;

-- name: UpsertUserIdentity :exec
INSERT INTO user_identity (user_id, provider, provider_subject)
VALUES ($1, $2, $3)
ON CONFLICT (provider, provider_subject) DO NOTHING;

-- name: ListRoleAssignmentsByUser :many
SELECT id, organization_id, user_id, role, scope_type, scope_id, created_at
FROM role_assignment
WHERE user_id = $1
ORDER BY created_at ASC;

-- name: ListRoleAssignmentsByOrg :many
SELECT id, organization_id, user_id, role, scope_type, scope_id, created_at
FROM role_assignment
WHERE organization_id = $1
ORDER BY created_at ASC;

-- name: UpsertRoleAssignment :one
INSERT INTO role_assignment (organization_id, user_id, role, scope_type, scope_id)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (user_id, scope_type, scope_id)
DO UPDATE SET role = EXCLUDED.role
RETURNING id, organization_id, user_id, role, scope_type, scope_id, created_at;

-- name: DeleteRoleAssignment :one
DELETE FROM role_assignment
WHERE id = $1 AND organization_id = $2
RETURNING id;

-- name: DeleteRoleAssignmentsByUser :exec
DELETE FROM role_assignment
WHERE user_id = $1 AND organization_id = $2;

-- name: CountOrgAdmins :one
SELECT count(DISTINCT user_id)::int AS total
FROM role_assignment
WHERE organization_id = $1
  AND role = 'admin'
  AND scope_type = 'organization';

-- name: CreateUserSession :one
INSERT INTO user_session (user_id, token_hash, expires_at, user_agent)
VALUES ($1, $2, $3, $4)
RETURNING id, user_id, token_hash, expires_at, created_at, last_seen_at, user_agent;

-- name: GetValidUserSessionByHash :one
SELECT s.id AS session_id, s.user_id, s.expires_at, s.created_at AS session_created_at,
       u.organization_id, u.email, u.name, u.avatar_url, u.created_at, u.last_login_at
FROM user_session s
INNER JOIN app_user u ON u.id = s.user_id
WHERE s.token_hash = $1
  AND s.expires_at > now()
LIMIT 1;

-- name: TouchUserSession :exec
UPDATE user_session
SET last_seen_at = now()
WHERE id = $1;

-- name: RenewUserSession :exec
UPDATE user_session
SET last_seen_at = now(), expires_at = $2
WHERE id = $1;

-- name: DeleteUserSessionByHash :exec
DELETE FROM user_session
WHERE token_hash = $1;

-- name: DeleteExpiredUserSessions :exec
DELETE FROM user_session
WHERE expires_at <= now();

-- name: CreateUserAPIToken :one
INSERT INTO user_api_token (user_id, name, token_prefix, token_hash, scopes, expires_at)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING id, user_id, name, token_prefix, token_hash, scopes, expires_at, revoked_at, last_used_at, created_at;

-- name: ListUserAPITokens :many
SELECT id, user_id, name, token_prefix, scopes, expires_at, revoked_at, last_used_at, created_at
FROM user_api_token
WHERE user_id = $1
ORDER BY created_at DESC;

-- name: GetActiveUserAPITokenByHash :one
SELECT t.id AS token_id, t.user_id, t.scopes, t.expires_at,
       u.organization_id, u.email, u.name, u.avatar_url, u.created_at, u.last_login_at
FROM user_api_token t
INNER JOIN app_user u ON u.id = t.user_id
WHERE t.token_hash = $1
  AND t.revoked_at IS NULL
  AND (t.expires_at IS NULL OR t.expires_at > now())
LIMIT 1;

-- name: TouchUserAPIToken :exec
UPDATE user_api_token
SET last_used_at = now()
WHERE id = $1;

-- name: RevokeUserAPIToken :one
UPDATE user_api_token
SET revoked_at = now()
WHERE id = $1
  AND user_id = $2
  AND revoked_at IS NULL
RETURNING id;
