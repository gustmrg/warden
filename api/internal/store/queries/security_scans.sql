-- name: CreateSecurityScanRun :one
INSERT INTO security_scan_run (
    organization_id, project_id, target_id, triggered_by_user_id, source, tool_name, tool_version,
    status, commit_sha, summary, error_message,
    findings_total, findings_new, findings_resolved, started_at, finished_at
)
VALUES (
    $1, $2, $3, $4, $5, $6, $7,
    $8, $9, $10, $11,
    $12, $13, $14, $15, $16
)
RETURNING *;

-- name: UpdateSecurityScanRunSummary :one
UPDATE security_scan_run
SET status = $2,
    summary = $3,
    error_message = $4,
    findings_total = $5,
    findings_new = $6,
    findings_resolved = $7,
    finished_at = $8,
    updated_at = now()
WHERE id = $1
RETURNING *;

-- name: GetSecurityScanRunByID :one
SELECT
    r.*,
    p.name AS project_name,
    t.name AS target_name,
    t.url AS target_url
FROM security_scan_run r
INNER JOIN project p ON p.id = r.project_id
LEFT JOIN project_target t ON t.id = r.target_id
WHERE r.id = $1
LIMIT 1;

-- name: ListSecurityScanRuns :many
SELECT
    r.*,
    p.name AS project_name,
    t.name AS target_name,
    t.url AS target_url
FROM security_scan_run r
INNER JOIN project p ON p.id = r.project_id
LEFT JOIN project_target t ON t.id = r.target_id
WHERE (sqlc.narg(project_id)::uuid IS NULL OR r.project_id = sqlc.narg(project_id))
  AND (sqlc.narg(target_id)::uuid IS NULL OR r.target_id = sqlc.narg(target_id))
  AND (sqlc.narg(source)::security_scan_source IS NULL OR r.source = sqlc.narg(source))
  AND (sqlc.narg(status)::security_scan_status IS NULL OR r.status = sqlc.narg(status))
ORDER BY r.created_at DESC
LIMIT 200;

-- name: ListSecurityFindingsByProjectAndTool :many
SELECT *
FROM security_finding
WHERE project_id = $1
  AND source = $2
  AND tool_name = $3
  AND (sqlc.narg(target_id)::uuid IS NULL OR target_id = sqlc.narg(target_id));

-- name: GetSecurityFindingByProjectFingerprint :one
SELECT *
FROM security_finding
WHERE project_id = $1
  AND fingerprint = $2
LIMIT 1;

-- name: CreateSecurityFinding :one
INSERT INTO security_finding (
    organization_id, project_id, target_id, last_scan_run_id, source, tool_name, category,
    fingerprint, rule_id, title, description, severity, cwe_id, owasp_category,
    location, method, evidence_redacted, remediation, status, first_seen_at, last_seen_at
)
VALUES (
    $1, $2, $3, $4, $5, $6, $7,
    $8, $9, $10, $11, $12, $13, $14,
    $15, $16, $17, $18, 'open', $19, $19
)
RETURNING *;

-- name: UpdateSecurityFindingObservation :one
UPDATE security_finding
SET last_scan_run_id = $2,
    target_id = COALESCE($3, target_id),
    category = $4,
    rule_id = $5,
    title = $6,
    description = $7,
    severity = $8,
    cwe_id = $9,
    owasp_category = $10,
    location = $11,
    method = $12,
    evidence_redacted = $13,
    remediation = $14,
    status = $15,
    last_seen_at = $16,
    resolved_at = $17,
    accepted_expires_at = $18
WHERE id = $1
RETURNING *;

-- name: ResolveSecurityFinding :exec
UPDATE security_finding
SET status = 'resolved',
    resolved_at = $2
WHERE id = $1;

-- name: GetSecurityFindingByID :one
SELECT *
FROM security_finding
WHERE id = $1
LIMIT 1;

-- name: GetSecurityFindingDetailByID :one
SELECT
    f.*,
    p.name AS project_name,
    t.name AS target_name,
    t.url AS target_url
FROM security_finding f
INNER JOIN project p ON p.id = f.project_id
LEFT JOIN project_target t ON t.id = f.target_id
WHERE f.id = $1
LIMIT 1;

-- name: ListSecurityFindingsEnriched :many
SELECT
    f.*,
    p.name AS project_name,
    t.name AS target_name,
    t.url AS target_url
FROM security_finding f
INNER JOIN project p ON p.id = f.project_id
LEFT JOIN project_target t ON t.id = f.target_id
WHERE (sqlc.narg(project_id)::uuid IS NULL OR f.project_id = sqlc.narg(project_id))
  AND (sqlc.narg(target_id)::uuid IS NULL OR f.target_id = sqlc.narg(target_id))
  AND (sqlc.narg(status)::finding_status IS NULL OR f.status = sqlc.narg(status))
  AND (sqlc.narg(severity)::severity IS NULL OR f.severity = sqlc.narg(severity))
  AND (sqlc.narg(category)::security_finding_category IS NULL OR f.category = sqlc.narg(category))
  AND (sqlc.narg(source)::security_scan_source IS NULL OR f.source = sqlc.narg(source))
  AND (
      sqlc.narg(search)::text IS NULL
      OR lower(f.rule_id || ' ' || f.title || ' ' || f.location || ' ' || f.tool_name || ' ' || p.name || ' ' || COALESCE(f.cwe_id, ''))
         LIKE '%' || lower(sqlc.narg(search)) || '%'
  )
ORDER BY
    CASE f.severity
        WHEN 'critical' THEN 1
        WHEN 'high' THEN 2
        WHEN 'medium' THEN 3
        WHEN 'low' THEN 4
        ELSE 5
    END ASC,
    f.last_seen_at DESC
LIMIT 500;

-- name: UpdateSecurityFindingTriage :one
UPDATE security_finding
SET status = $2,
    justification = $3,
    accepted_expires_at = $4,
    decided_by = $5,
    resolved_at = CASE WHEN $2::finding_status = 'open' THEN NULL ELSE resolved_at END
WHERE id = $1
RETURNING *;

-- name: UpdateSecurityFindingExternalIssue :one
UPDATE security_finding
SET external_issue_url = $2
WHERE id = $1
RETURNING *;

-- name: CreateSecurityFindingEvent :exec
INSERT INTO security_finding_event (
    organization_id, finding_id, actor_user_id, event_type, from_status, to_status, note
)
VALUES ($1, $2, $3, $4, $5, $6, $7);

-- name: ListSecurityFindingEventsByFindingIDs :many
SELECT id, organization_id, finding_id, actor_user_id, event_type, from_status, to_status, note, created_at
FROM security_finding_event
WHERE finding_id = ANY(sqlc.arg(finding_ids)::uuid[])
ORDER BY created_at ASC;

-- name: ListSecurityFindingEventsByFindingIDDesc :many
SELECT id, organization_id, finding_id, actor_user_id, event_type, from_status, to_status, note, created_at
FROM security_finding_event
WHERE finding_id = $1
ORDER BY created_at DESC;

-- name: ClaimNextQueuedSecurityScanRun :one
WITH next_run AS (
    SELECT id
    FROM security_scan_run
    WHERE status = 'queued'
      AND source IN ('zap_baseline', 'zap_api')
    ORDER BY created_at ASC
    FOR UPDATE SKIP LOCKED
    LIMIT 1
)
UPDATE security_scan_run r
SET status = 'running',
    started_at = now(),
    updated_at = now()
FROM next_run
WHERE r.id = next_run.id
RETURNING r.*;

-- name: UpdateSecurityScanRunProgress :one
UPDATE security_scan_run
SET status = $2,
    summary = COALESCE($3, summary),
    error_message = COALESCE($4, error_message),
    log_tail = COALESCE($5, log_tail),
    finished_at = COALESCE($6, finished_at),
    updated_at = now()
WHERE id = $1
RETURNING *;

-- name: CancelSecurityScanRun :one
UPDATE security_scan_run
SET status = 'cancelled',
    summary = COALESCE(summary, 'Cancelled by user'),
    finished_at = now(),
    updated_at = now()
WHERE id = $1
  AND status IN ('queued', 'running')
RETURNING *;

-- name: GetSecurityScanRunStatus :one
SELECT id, status
FROM security_scan_run
WHERE id = $1
LIMIT 1;
