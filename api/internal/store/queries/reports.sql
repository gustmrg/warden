-- name: ListReportFindings :many
WITH latest_snapshots AS (
    SELECT DISTINCT ON (project_id) id, project_id
    FROM snapshot
    WHERE project_id = ANY(sqlc.arg(project_ids)::uuid[])
    ORDER BY project_id, received_at DESC
)
SELECT
    f.id, f.project_id, p.name AS project_name, p.group_id, g.name AS group_name,
    f.status, f.first_seen_at, f.resolved_at, f.due_at, f.accepted_expires_at,
    f.decided_by, f.justification,
    pv.name AS pkg_name, pv.version AS pkg_version,
    a.canonical_id, a.severity, a.in_kev,
    COALESCE(comp.is_dev, false) AS is_dev
FROM finding f
INNER JOIN project p ON p.id = f.project_id
INNER JOIN client_group g ON g.id = p.group_id
INNER JOIN advisory a ON a.id = f.advisory_id
INNER JOIN package_version pv ON pv.id = f.package_version_id
LEFT JOIN latest_snapshots ls ON ls.project_id = f.project_id
LEFT JOIN LATERAL (
    SELECT sc.is_dev
    FROM snapshot_component sc
    WHERE sc.snapshot_id = ls.id
      AND sc.package_version_id = f.package_version_id
    ORDER BY sc.is_dev ASC
    LIMIT 1
) comp ON true
WHERE f.project_id = ANY(sqlc.arg(project_ids)::uuid[])
  AND (
    f.status IN ('open', 'accepted')
    OR f.resolved_at >= sqlc.arg(since)::pg_catalog.timestamptz
    OR f.first_seen_at >= sqlc.arg(since)::pg_catalog.timestamptz
  )
ORDER BY f.first_seen_at;
