-- name: ListAlertChannelsByOrg :many
SELECT id, type, name, target_hint, created_at
FROM notification_channel
WHERE organization_id = $1
ORDER BY name ASC;

-- name: GetAlertChannelByID :one
SELECT id, organization_id, type, name, webhook_url_encrypted, target_hint, created_at
FROM notification_channel
WHERE id = $1
LIMIT 1;

-- name: GetAlertChannelByIDAndOrg :one
SELECT id
FROM notification_channel
WHERE id = $1 AND organization_id = $2
LIMIT 1;

-- name: CreateAlertChannel :one
INSERT INTO notification_channel (
    organization_id, type, name, webhook_url_encrypted, target_hint
)
VALUES ($1, $2, $3, $4, $5)
RETURNING id, type, name, target_hint, created_at;

-- name: UpdateAlertChannel :one
UPDATE notification_channel
SET name = $3, webhook_url_encrypted = $4, target_hint = $5
WHERE id = $1 AND organization_id = $2
RETURNING id, type, name, target_hint, created_at;

-- name: HasAlertRuleForChannel :one
SELECT EXISTS (
    SELECT 1 FROM alert_rule WHERE channel_id = $1
) AS in_use;

-- name: DeleteAlertChannel :one
DELETE FROM notification_channel
WHERE id = $1
RETURNING id;

-- name: ListAlertRulesByOrg :many
SELECT
    id, organization_id, project_id, channel_id, min_severity,
    include_kev, include_dev, notify_onboarding, created_at
FROM alert_rule
WHERE organization_id = $1
ORDER BY created_at ASC;

-- name: ListAlertRulesForProjectOrOrg :many
SELECT
    r.id AS rule_id,
    r.organization_id AS rule_org_id,
    r.project_id AS rule_project_id,
    r.channel_id AS rule_channel_id,
    r.min_severity,
    r.include_kev,
    r.include_dev,
    r.notify_onboarding,
    c.id AS channel_id,
    c.type AS channel_type,
    c.name AS channel_name,
    c.webhook_url_encrypted,
    c.target_hint
FROM alert_rule r
INNER JOIN notification_channel c ON c.id = r.channel_id
WHERE r.organization_id = $1
  AND (r.project_id = $2 OR r.project_id IS NULL);

-- name: CreateAlertRule :one
INSERT INTO alert_rule (
    organization_id, project_id, channel_id, min_severity,
    include_kev, include_dev, notify_onboarding
)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING
    id, organization_id, project_id, channel_id, min_severity,
    include_kev, include_dev, notify_onboarding, created_at;

-- name: GetAlertRuleByIDAndOrg :one
SELECT
    id, organization_id, project_id, channel_id, min_severity,
    include_kev, include_dev, notify_onboarding, created_at
FROM alert_rule
WHERE id = $1 AND organization_id = $2
LIMIT 1;

-- name: UpdateAlertRule :one
UPDATE alert_rule
SET
    channel_id = $3,
    min_severity = $4,
    include_kev = $5,
    include_dev = $6,
    notify_onboarding = $7
WHERE id = $1 AND organization_id = $2
RETURNING
    id, organization_id, project_id, channel_id, min_severity,
    include_kev, include_dev, notify_onboarding, created_at;

-- name: DeleteAlertRule :one
DELETE FROM alert_rule
WHERE id = $1
RETURNING id;

-- name: InsertAlertDelivery :exec
INSERT INTO alert_delivery (channel_id, project_id, message)
VALUES ($1, $2, $3);

-- name: ClaimNextAlertDelivery :one
SELECT
    ad.id AS delivery_id,
    ad.channel_id,
    ad.project_id,
    ad.message,
    ad.attempts,
    ad.next_attempt_at,
    c.type AS channel_type,
    c.name AS channel_name,
    c.webhook_url_encrypted,
    c.target_hint
FROM alert_delivery ad
INNER JOIN notification_channel c ON c.id = ad.channel_id
WHERE ad.next_attempt_at <= now()
ORDER BY ad.next_attempt_at ASC, ad.id ASC
LIMIT 1
FOR UPDATE OF ad SKIP LOCKED;

-- name: UpdateAlertDeliveryRetry :exec
UPDATE alert_delivery
SET
    attempts = $2,
    next_attempt_at = clock_timestamp() + ($3::double precision * interval '1 second')
WHERE id = $1;

-- name: MarkAlertDeliveryPermanentFailure :exec
UPDATE alert_delivery
SET
    attempts = $2,
    next_attempt_at = NULL
WHERE id = $1;

-- name: DeleteAlertDelivery :exec
DELETE FROM alert_delivery
WHERE id = $1;
