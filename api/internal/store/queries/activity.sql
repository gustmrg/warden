-- name: ListActivity :many
SELECT
    e.id, e.event_type, e.note, e.details, e.created_at,
    f.id AS finding_id, f.status AS finding_status,
    p.id AS project_id, p.name AS project_name,
    a.canonical_id, a.title AS advisory_title, a.severity, a.in_kev, a.epss,
    pv.name AS package_name, pv.version AS package_version,
    pa.fixed_version
FROM finding_event e
INNER JOIN finding f ON f.id = e.finding_id
INNER JOIN project p ON p.id = f.project_id
INNER JOIN advisory a ON a.id = f.advisory_id
INNER JOIN package_version pv ON pv.id = f.package_version_id
LEFT JOIN package_advisory pa
    ON pa.package_version_id = f.package_version_id
   AND pa.advisory_id = f.advisory_id
WHERE f.project_id = ANY(sqlc.arg(project_ids)::uuid[])
  AND e.event_type = ANY(sqlc.arg(event_types)::text[])
  AND (
      sqlc.narg(before_created_at)::pg_catalog.timestamptz IS NULL
      OR (e.created_at, e.id) < (sqlc.narg(before_created_at)::pg_catalog.timestamptz, sqlc.narg(before_id)::uuid)
  )
ORDER BY e.created_at DESC, e.id DESC
LIMIT sqlc.arg(row_limit);

-- name: CountActivitySince :one
SELECT count(*)::int
FROM finding_event e
INNER JOIN finding f ON f.id = e.finding_id
WHERE f.project_id = ANY(sqlc.arg(project_ids)::uuid[])
  AND e.event_type = ANY(sqlc.arg(event_types)::text[])
  AND e.created_at > sqlc.arg(since)::pg_catalog.timestamptz;

-- name: GetUserActivitySeen :one
SELECT seen_at FROM user_activity_seen WHERE user_id = $1;

-- name: MarkUserActivitySeen :one
INSERT INTO user_activity_seen (user_id, seen_at)
VALUES ($1, $2)
ON CONFLICT (user_id) DO UPDATE
SET seen_at = GREATEST(user_activity_seen.seen_at, EXCLUDED.seen_at)
RETURNING seen_at;
