-- name: ListFindingsByProject :many
SELECT
    id, organization_id, project_id, package_key, package_version_id,
    canonical_advisory_id, advisory_id, status, first_seen_at,
    resolved_at, due_at, accepted_expires_at, decided_by,
    justification, external_issue_url,
    kev_seen, epss_baseline, fixed_version_seen
FROM finding
WHERE project_id = $1;

-- name: ListActiveFindingPackageIDsByProject :many
SELECT DISTINCT package_version_id
FROM finding
WHERE project_id = $1
  AND status NOT IN ('resolved', 'withdrawn');

-- name: CountFindingsByProject :many
SELECT project_id, count(*)::int AS total
FROM finding
GROUP BY project_id;

-- name: GetFindingByID :one
SELECT
    id, organization_id, project_id, package_key, package_version_id,
    canonical_advisory_id, advisory_id, status, first_seen_at,
    resolved_at, due_at, accepted_expires_at, decided_by,
    justification, external_issue_url,
    kev_seen, epss_baseline, fixed_version_seen
FROM finding
WHERE id = $1
LIMIT 1;

-- name: GetFindingDetailByID :one
SELECT
    f.id, f.organization_id, f.project_id, f.package_key, f.package_version_id,
    f.canonical_advisory_id, f.advisory_id, f.status, f.first_seen_at,
    f.resolved_at, f.due_at, f.accepted_expires_at, f.decided_by,
    f.justification, f.external_issue_url,
    p.name AS project_name,
    pv.purl, pv.ecosystem, pv.name AS pkg_name, pv.version AS pkg_version,
    pa.fixed_version,
    a.canonical_id, a.aliases, a.title AS adv_title, a.summary AS adv_summary,
    a.severity, a.cvss_vector, a.cvss_score, a.epss, a.in_kev,
    a.published_at, a.modified_at, a.withdrawn_at, a.source AS adv_source,
    a.source_url, a.license
FROM finding f
INNER JOIN advisory a ON a.id = f.advisory_id
INNER JOIN package_version pv ON pv.id = f.package_version_id
INNER JOIN project p ON p.id = f.project_id
LEFT JOIN package_advisory pa
    ON pa.package_version_id = f.package_version_id
   AND pa.advisory_id = f.advisory_id
WHERE f.id = $1
LIMIT 1;

-- name: ListFindingsEnriched :many
WITH latest_snapshots AS (
    SELECT DISTINCT ON (project_id) id, project_id
    FROM snapshot
    ORDER BY project_id, received_at DESC
)
SELECT
    f.id, f.project_id, f.status, f.first_seen_at, f.resolved_at,
    f.due_at, f.accepted_expires_at, f.decided_by, f.justification,
    f.external_issue_url,
    p.name AS project_name,
    pv.purl, pv.ecosystem, pv.name AS pkg_name, pv.version AS pkg_version,
    pa.fixed_version,
    COALESCE(comp.is_direct, false) AS is_direct,
    COALESCE(comp.is_dev, false) AS is_dev,
    COALESCE(comp.manifest_path, '') AS manifest_path,
    comp.introduced_by,
    a.canonical_id, a.aliases, a.title AS adv_title, a.summary AS adv_summary,
    a.severity, a.cvss_score, a.cvss_vector, a.epss, a.in_kev,
    a.published_at, a.source_url
FROM finding f
INNER JOIN advisory a ON a.id = f.advisory_id
INNER JOIN package_version pv ON pv.id = f.package_version_id
INNER JOIN project p ON p.id = f.project_id
LEFT JOIN package_advisory pa
    ON pa.package_version_id = f.package_version_id
   AND pa.advisory_id = f.advisory_id
LEFT JOIN latest_snapshots ls ON ls.project_id = f.project_id
LEFT JOIN LATERAL (
    SELECT sc.is_direct, sc.is_dev, sc.manifest_path, sc.introduced_by
    FROM snapshot_component sc
    WHERE sc.snapshot_id = ls.id
      AND sc.package_version_id = f.package_version_id
    ORDER BY sc.is_dev ASC, sc.is_direct DESC
    LIMIT 1
) comp ON true
WHERE (sqlc.narg(project_id)::uuid IS NULL OR f.project_id = sqlc.narg(project_id))
  AND (sqlc.narg(status)::finding_status IS NULL OR f.status = sqlc.narg(status))
  AND (sqlc.narg(severity)::severity IS NULL OR a.severity = sqlc.narg(severity))
  AND (sqlc.narg(is_dev)::boolean IS NULL OR COALESCE(comp.is_dev, false) = sqlc.narg(is_dev))
  AND (sqlc.narg(in_kev)::boolean IS NULL OR a.in_kev = sqlc.narg(in_kev))
  AND (
      sqlc.narg(search)::text IS NULL
      OR lower(pv.name || ' ' || a.canonical_id || ' ' || a.title || ' ' || p.name)
         LIKE '%' || lower(sqlc.narg(search)) || '%'
  );

-- name: ListFindingEventsByFindingIDs :many
SELECT id, organization_id, finding_id, actor_user_id, event_type, from_status, to_status, note, created_at
FROM finding_event
WHERE finding_id = ANY(sqlc.arg(finding_ids)::uuid[])
ORDER BY created_at ASC;

-- name: ListFindingEventsByFindingIDDesc :many
SELECT id, organization_id, finding_id, actor_user_id, event_type, from_status, to_status, note, created_at
FROM finding_event
WHERE finding_id = $1
ORDER BY created_at DESC;

-- name: CreateFinding :one
INSERT INTO finding (
    organization_id, project_id, package_key, package_version_id,
    canonical_advisory_id, advisory_id, status, first_seen_at, due_at,
    kev_seen, epss_baseline, fixed_version_seen
)
VALUES ($1, $2, $3, $4, $5, $6, 'open', $7, $8, $9, $10, $11)
RETURNING id;

-- name: UpdateFindingChangeBaseline :exec
UPDATE finding
SET kev_seen = $2, epss_baseline = $3, fixed_version_seen = $4
WHERE id = $1;

-- name: UpdateFindingStatusAndPackage :exec
UPDATE finding
SET status = $2, package_version_id = $3
WHERE id = $1;

-- name: UpdateFindingReopened :exec
UPDATE finding
SET status = 'open', resolved_at = NULL, package_version_id = $2
WHERE id = $1;

-- name: UpdateFindingPackageVersion :exec
UPDATE finding
SET package_version_id = $2
WHERE id = $1;

-- name: UpdateFindingResolved :exec
UPDATE finding
SET status = 'resolved', resolved_at = $2
WHERE id = $1;

-- name: UpdateFindingExternalIssue :one
UPDATE finding
SET external_issue_url = $2
WHERE id = $1
RETURNING
    id, organization_id, project_id, package_key, package_version_id,
    canonical_advisory_id, advisory_id, status, first_seen_at,
    resolved_at, due_at, accepted_expires_at, decided_by,
    justification, external_issue_url,
    kev_seen, epss_baseline, fixed_version_seen;

-- name: UpdateFindingTriage :one
UPDATE finding
SET
    status = $2,
    justification = COALESCE(sqlc.narg(justification), justification),
    accepted_expires_at = $3,
    decided_by = COALESCE(sqlc.narg(decided_by), decided_by)
WHERE id = $1
RETURNING
    id, organization_id, project_id, package_key, package_version_id,
    canonical_advisory_id, advisory_id, status, first_seen_at,
    resolved_at, due_at, accepted_expires_at, decided_by,
    justification, external_issue_url,
    kev_seen, epss_baseline, fixed_version_seen;

-- name: CreateFindingEvent :exec
INSERT INTO finding_event (organization_id, finding_id, actor_user_id, event_type, from_status, to_status, note, details)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8);
