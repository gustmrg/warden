-- name: ListRatedAdvisoriesByCanonicalIDs :many
SELECT canonical_id, severity, cvss_vector, cvss_score
FROM advisory
WHERE canonical_id = ANY(sqlc.arg(canonical_ids)::text[])
  AND severity <> 'unknown';

-- name: UpsertAdvisory :one
INSERT INTO advisory (
    canonical_id, aliases, title, summary, severity,
    cvss_vector, cvss_score, epss, in_kev,
    published_at, modified_at, withdrawn_at,
    source, source_url, license, raw
)
VALUES (
    $1, $2, $3, $4, $5,
    $6, $7, $8, $9,
    $10, $11, $12,
    $13, $14, $15, $16
)
ON CONFLICT (canonical_id) DO UPDATE SET
    aliases = EXCLUDED.aliases,
    title = EXCLUDED.title,
    summary = EXCLUDED.summary,
    severity = EXCLUDED.severity,
    cvss_vector = EXCLUDED.cvss_vector,
    cvss_score = EXCLUDED.cvss_score,
    epss = EXCLUDED.epss,
    in_kev = EXCLUDED.in_kev,
    modified_at = EXCLUDED.modified_at,
    withdrawn_at = EXCLUDED.withdrawn_at,
    source_url = EXCLUDED.source_url,
    raw = EXCLUDED.raw
RETURNING
    id, canonical_id, aliases, title, summary, severity,
    cvss_vector, cvss_score, epss, in_kev,
    published_at, modified_at, withdrawn_at,
    source, source_url, license;

-- name: UpsertPackageAdvisoriesBatch :exec
INSERT INTO package_advisory (package_version_id, advisory_id, fixed_version)
SELECT
    unnest(sqlc.arg(package_version_ids)::uuid[]),
    unnest(sqlc.arg(advisory_ids)::uuid[]),
    NULLIF(unnest(sqlc.arg(fixed_versions)::text[]), '')
ON CONFLICT (package_version_id, advisory_id) DO UPDATE
SET fixed_version = EXCLUDED.fixed_version;

-- name: UpsertSourceSync :exec
INSERT INTO source_sync (source, last_synced_at, cursor)
VALUES ($1, $2, $3)
ON CONFLICT (source) DO UPDATE SET
    last_synced_at = EXCLUDED.last_synced_at,
    cursor = EXCLUDED.cursor;

-- name: ListSourceSyncs :many
SELECT source, last_synced_at, cursor
FROM source_sync
ORDER BY source ASC;
