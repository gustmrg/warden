-- name: GetLatestSnapshotByProject :one
SELECT id, organization_id, project_id, commit_sha, content_hash, source, received_at
FROM snapshot
WHERE project_id = $1
ORDER BY received_at DESC
LIMIT 1;

-- name: CreateSnapshot :one
INSERT INTO snapshot (organization_id, project_id, commit_sha, content_hash, source)
VALUES ($1, $2, $3, $4, $5)
RETURNING id, organization_id, project_id, commit_sha, content_hash, source, received_at;

-- name: UpsertPackageVersionsBatch :many
INSERT INTO package_version (purl, ecosystem, name, version)
SELECT
    unnest(sqlc.arg(purls)::text[]),
    unnest(sqlc.arg(ecosystems)::text[]),
    unnest(sqlc.arg(names)::text[]),
    unnest(sqlc.arg(versions)::text[])
ON CONFLICT (purl) DO UPDATE SET ecosystem = EXCLUDED.ecosystem
RETURNING id, purl, ecosystem, name, version;

-- name: InsertSnapshotComponentsBatch :exec
INSERT INTO snapshot_component (
    snapshot_id, package_version_id, is_direct, is_dev, manifest_path, introduced_by
)
SELECT
    sqlc.arg(snapshot_id)::uuid,
    unnest(sqlc.arg(package_version_ids)::uuid[]),
    unnest(sqlc.arg(is_directs)::boolean[]),
    unnest(sqlc.arg(is_devs)::boolean[]),
    unnest(sqlc.arg(manifest_paths)::text[]),
    NULLIF(unnest(sqlc.arg(introduced_bys)::text[]), '')
ON CONFLICT (snapshot_id, package_version_id, manifest_path) DO NOTHING;

-- name: ListSnapshotComponentsWithPackage :many
SELECT
    sc.snapshot_id,
    sc.package_version_id,
    sc.is_direct,
    sc.is_dev,
    sc.manifest_path,
    sc.introduced_by,
    pv.purl,
    pv.ecosystem,
    pv.name,
    pv.version
FROM snapshot_component sc
INNER JOIN package_version pv ON pv.id = sc.package_version_id
WHERE sc.snapshot_id = $1;

-- name: ListSnapshotEcosystemCounts :many
SELECT pv.ecosystem, count(*)::int AS count
FROM snapshot_component sc
INNER JOIN package_version pv ON pv.id = sc.package_version_id
WHERE sc.snapshot_id = $1
GROUP BY pv.ecosystem
ORDER BY count DESC, pv.ecosystem ASC;
