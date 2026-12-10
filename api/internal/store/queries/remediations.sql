-- name: ListEnrichedOpenFindingsForRemediation :many
WITH latest_snapshot AS (
    SELECT id
    FROM snapshot
    WHERE project_id = $1
    ORDER BY received_at DESC
    LIMIT 1
)
SELECT
    f.id,
    f.organization_id,
    f.project_id,
    f.package_key,
    f.status,
    f.due_at,
    pv.ecosystem,
    pv.name AS pkg_name,
    pv.version AS pkg_version,
    pa.fixed_version,
    COALESCE(comp.is_direct, false) AS is_direct,
    COALESCE(comp.is_dev, false) AS is_dev,
    COALESCE(comp.manifest_path, '') AS manifest_path,
    comp.introduced_by,
    a.canonical_id,
    a.aliases,
    a.title AS adv_title,
    a.summary AS adv_summary,
    a.severity,
    a.cvss_score,
    a.epss,
    a.in_kev,
    a.source_url
FROM finding f
INNER JOIN advisory a ON a.id = f.advisory_id
INNER JOIN package_version pv ON pv.id = f.package_version_id
LEFT JOIN package_advisory pa
    ON pa.package_version_id = f.package_version_id
   AND pa.advisory_id = f.advisory_id
LEFT JOIN latest_snapshot ls ON true
LEFT JOIN LATERAL (
    SELECT sc.is_direct, sc.is_dev, sc.manifest_path, sc.introduced_by
    FROM snapshot_component sc
    WHERE sc.snapshot_id = ls.id
      AND sc.package_version_id = f.package_version_id
    ORDER BY sc.is_dev ASC, sc.is_direct DESC
    LIMIT 1
) comp ON true
WHERE f.project_id = $1
  AND f.status = 'open'
  AND (sqlc.narg(finding_id)::uuid IS NULL OR f.id = sqlc.narg(finding_id))
  AND (sqlc.narg(package_key)::text IS NULL OR f.package_key = sqlc.narg(package_key))
ORDER BY a.in_kev DESC, a.severity ASC, COALESCE(a.epss, 0) DESC, a.canonical_id ASC;

-- name: CreateRemediationRun :one
INSERT INTO remediation_run (
    id, organization_id, project_id, agent_profile_id, triggered_by_user_id,
    scope_type, package_key, status, prompt_snapshot, base_branch, branch_name, open_as_draft
)
VALUES ($1, $2, $3, $4, $5, $6, $7, 'queued', $8, $9, $10, $11)
RETURNING
    id, organization_id, project_id, agent_profile_id, triggered_by_user_id,
    scope_type, package_key, status, prompt_snapshot, base_branch, branch_name,
    open_as_draft, workspace_path, commit_sha, pr_url, pr_number,
    summary, error_message, log_tail, started_at, finished_at, created_at, updated_at,
    agent_name, agent_model, agent_preset, agent_cli_binary,
    input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, total_tokens,
    cost_usd, log_truncated, report_json;

-- name: AddRemediationRunFinding :exec
INSERT INTO remediation_run_finding (run_id, finding_id)
VALUES ($1, $2)
ON CONFLICT DO NOTHING;

-- name: GetRemediationRunDetailByID :one
SELECT
    r.id, r.organization_id, r.project_id, r.agent_profile_id, r.triggered_by_user_id,
    r.scope_type, r.package_key, r.status, r.prompt_snapshot, r.base_branch, r.branch_name,
    r.open_as_draft, r.workspace_path, r.commit_sha, r.pr_url, r.pr_number,
    r.summary, r.error_message, r.log_tail, r.started_at, r.finished_at, r.created_at, r.updated_at,
    r.agent_name, r.agent_model, r.agent_preset, r.agent_cli_binary,
    r.input_tokens, r.output_tokens, r.cache_read_tokens, r.cache_write_tokens, r.total_tokens,
    r.cost_usd, r.log_truncated, r.report_json,
    p.name AS project_name,
    p.group_id AS project_group_id,
    g.name AS group_name,
    o.name AS org_name,
    ap.name AS agent_profile_name,
    ap.model AS agent_profile_model,
    ap.preset AS agent_profile_preset,
    ap.cli_binary AS agent_profile_cli_binary,
    u.name AS triggered_by_name,
    u.email AS triggered_by_email
FROM remediation_run r
INNER JOIN project p ON p.id = r.project_id
INNER JOIN client_group g ON g.id = p.group_id
INNER JOIN organization o ON o.id = r.organization_id
LEFT JOIN agent_profile ap ON ap.id = r.agent_profile_id
LEFT JOIN app_user u ON u.id = r.triggered_by_user_id
WHERE r.id = $1
LIMIT 1;

-- name: ListRemediationRuns :many
SELECT
    r.id, r.organization_id, r.project_id, r.agent_profile_id, r.triggered_by_user_id,
    r.scope_type, r.package_key, r.status, r.prompt_snapshot, r.base_branch, r.branch_name,
    r.open_as_draft, r.workspace_path, r.commit_sha, r.pr_url, r.pr_number,
    r.summary, r.error_message, r.log_tail, r.started_at, r.finished_at, r.created_at, r.updated_at,
    r.agent_name, r.agent_model, r.agent_preset, r.agent_cli_binary,
    r.input_tokens, r.output_tokens, r.cache_read_tokens, r.cache_write_tokens, r.total_tokens,
    r.cost_usd, r.log_truncated, r.report_json,
    p.name AS project_name,
    p.group_id AS project_group_id,
    ap.name AS agent_profile_name,
    ap.model AS agent_profile_model,
    ap.preset AS agent_profile_preset,
    ap.cli_binary AS agent_profile_cli_binary,
    u.name AS triggered_by_name,
    u.email AS triggered_by_email
FROM remediation_run r
INNER JOIN project p ON p.id = r.project_id
LEFT JOIN agent_profile ap ON ap.id = r.agent_profile_id
LEFT JOIN app_user u ON u.id = r.triggered_by_user_id
WHERE (sqlc.narg(project_id)::uuid IS NULL OR r.project_id = sqlc.narg(project_id))
  AND (sqlc.narg(status)::remediation_status IS NULL OR r.status = sqlc.narg(status))
  AND (
      sqlc.narg(finding_id)::uuid IS NULL
      OR EXISTS (
          SELECT 1 FROM remediation_run_finding rf
          WHERE rf.run_id = r.id AND rf.finding_id = sqlc.narg(finding_id)
      )
  )
ORDER BY r.created_at DESC
LIMIT $1;

-- name: ListRemediationRunFindingIDs :many
SELECT run_id, finding_id
FROM remediation_run_finding
WHERE run_id = ANY(sqlc.arg(run_ids)::uuid[]);

-- name: ListRemediationRunFindings :many
SELECT
    f.id,
    f.status,
    a.canonical_id AS advisory_id,
    a.title AS advisory_title,
    a.severity,
    a.in_kev,
    pv.ecosystem,
    pv.name AS package_name,
    pv.version AS package_version,
    pa.fixed_version
FROM remediation_run_finding rf
INNER JOIN finding f ON f.id = rf.finding_id
INNER JOIN advisory a ON a.id = f.advisory_id
INNER JOIN package_version pv ON pv.id = f.package_version_id
LEFT JOIN package_advisory pa
    ON pa.package_version_id = f.package_version_id
   AND pa.advisory_id = f.advisory_id
WHERE rf.run_id = $1
ORDER BY a.in_kev DESC, a.severity ASC, a.canonical_id ASC;

-- name: ClaimNextQueuedRemediationRun :one
WITH next_run AS (
    SELECT id
    FROM remediation_run
    WHERE status = 'queued'
    ORDER BY created_at ASC
    FOR UPDATE SKIP LOCKED
    LIMIT 1
)
UPDATE remediation_run r
SET
    status = 'cloning',
    started_at = COALESCE(r.started_at, now()),
    updated_at = now()
FROM next_run
WHERE r.id = next_run.id
RETURNING
    r.id, r.organization_id, r.project_id, r.agent_profile_id, r.triggered_by_user_id,
    r.scope_type, r.package_key, r.status, r.prompt_snapshot, r.base_branch, r.branch_name,
    r.open_as_draft, r.workspace_path, r.commit_sha, r.pr_url, r.pr_number,
    r.summary, r.error_message, r.log_tail, r.started_at, r.finished_at, r.created_at, r.updated_at,
    r.agent_name, r.agent_model, r.agent_preset, r.agent_cli_binary,
    r.input_tokens, r.output_tokens, r.cache_read_tokens, r.cache_write_tokens, r.total_tokens,
    r.cost_usd, r.log_truncated, r.report_json;

-- name: UpdateRemediationRunProgress :one
UPDATE remediation_run
SET
    status = $2,
    base_branch = COALESCE(NULLIF(sqlc.arg(base_branch)::text, ''), base_branch),
    branch_name = COALESCE(NULLIF(sqlc.arg(branch_name)::text, ''), branch_name),
    workspace_path = COALESCE(sqlc.narg(workspace_path), workspace_path),
    commit_sha = COALESCE(sqlc.narg(commit_sha), commit_sha),
    pr_url = COALESCE(sqlc.narg(pr_url), pr_url),
    pr_number = COALESCE(sqlc.narg(pr_number), pr_number),
    summary = COALESCE(sqlc.narg(summary), summary),
    error_message = COALESCE(sqlc.narg(error_message), error_message),
    log_tail = COALESCE(sqlc.narg(log_tail), log_tail),
    agent_model = COALESCE(NULLIF(sqlc.narg(agent_model)::text, ''), agent_model),
    input_tokens = COALESCE(sqlc.narg(input_tokens), input_tokens),
    output_tokens = COALESCE(sqlc.narg(output_tokens), output_tokens),
    cache_read_tokens = COALESCE(sqlc.narg(cache_read_tokens), cache_read_tokens),
    cache_write_tokens = COALESCE(sqlc.narg(cache_write_tokens), cache_write_tokens),
    total_tokens = COALESCE(sqlc.narg(total_tokens), total_tokens),
    cost_usd = COALESCE(sqlc.narg(cost_usd), cost_usd),
    report_json = COALESCE(sqlc.narg(report_json), report_json),
    finished_at = COALESCE(sqlc.narg(finished_at), finished_at),
    updated_at = now()
WHERE id = $1
  AND status NOT IN ('succeeded', 'no_changes', 'failed', 'cancelled')
RETURNING
    id, organization_id, project_id, agent_profile_id, triggered_by_user_id,
    scope_type, package_key, status, prompt_snapshot, base_branch, branch_name,
    open_as_draft, workspace_path, commit_sha, pr_url, pr_number,
    summary, error_message, log_tail, started_at, finished_at, created_at, updated_at,
    agent_name, agent_model, agent_preset, agent_cli_binary,
    input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, total_tokens,
    cost_usd, log_truncated, report_json;

-- name: CancelRemediationRun :one
UPDATE remediation_run
SET
    status = 'cancelled',
    error_message = COALESCE(sqlc.narg(error_message), error_message),
    finished_at = now(),
    updated_at = now()
WHERE id = $1
  AND status IN ('queued', 'cloning', 'running', 'verifying', 'opening_pr')
RETURNING
    id, organization_id, project_id, agent_profile_id, triggered_by_user_id,
    scope_type, package_key, status, prompt_snapshot, base_branch, branch_name,
    open_as_draft, workspace_path, commit_sha, pr_url, pr_number,
    summary, error_message, log_tail, started_at, finished_at, created_at, updated_at,
    agent_name, agent_model, agent_preset, agent_cli_binary,
    input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, total_tokens,
    cost_usd, log_truncated, report_json;

-- name: HasActiveRemediationScopeConflict :one
SELECT EXISTS (
    SELECT 1
    FROM remediation_run
    WHERE project_id = $1
      AND status IN ('queued', 'cloning', 'running', 'verifying', 'opening_pr')
      AND (scope_type = 'project' OR sqlc.arg(project_scope)::boolean)
) AS conflict;

-- name: SetRemediationRunAgentSnapshot :exec
UPDATE remediation_run
SET
    agent_name = $2,
    agent_model = $3,
    agent_preset = $4,
    agent_cli_binary = $5
WHERE id = $1;

-- name: MarkRemediationRunLogTruncated :exec
UPDATE remediation_run
SET
    log_truncated = true,
    updated_at = now()
WHERE id = $1
  AND log_truncated = false;

-- name: AppendRemediationRunLogChunk :exec
INSERT INTO remediation_run_log_chunk (run_id, seq, content)
VALUES ($1, $2, $3)
ON CONFLICT (run_id, seq) DO NOTHING;

-- name: ListRemediationRunLogChunks :many
SELECT seq, content, created_at
FROM remediation_run_log_chunk
WHERE run_id = $1
  AND seq > $2
ORDER BY seq ASC;

-- name: GetRemediationRunLogSize :one
SELECT COALESCE(SUM(octet_length(content)), 0)::bigint AS total_bytes
FROM remediation_run_log_chunk
WHERE run_id = $1;
