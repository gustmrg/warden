-- name: UpsertExternalIssueCache :one
INSERT INTO external_issue_cache (
    organization_id,
    connection_id,
    provider,
    external_id,
    external_key,
    url,
    title,
    status_name,
    status_category,
    assignee_name,
    assignee_email,
    container_key,
    container_name,
    parent_external_key,
    remote_links_json,
    remote_updated_at,
    synced_at
)
VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, now()
)
ON CONFLICT (connection_id, external_key) DO UPDATE SET
    external_id = EXCLUDED.external_id,
    url = EXCLUDED.url,
    title = EXCLUDED.title,
    status_name = EXCLUDED.status_name,
    status_category = EXCLUDED.status_category,
    assignee_name = EXCLUDED.assignee_name,
    assignee_email = EXCLUDED.assignee_email,
    container_key = EXCLUDED.container_key,
    container_name = EXCLUDED.container_name,
    parent_external_key = EXCLUDED.parent_external_key,
    remote_links_json = EXCLUDED.remote_links_json,
    remote_updated_at = EXCLUDED.remote_updated_at,
    synced_at = now()
RETURNING *;

-- name: ListExternalIssueCacheByConnection :many
SELECT *
FROM external_issue_cache
WHERE connection_id = $1 AND organization_id = $2
ORDER BY remote_updated_at DESC NULLS LAST, synced_at DESC
LIMIT $3;

-- name: GetExternalIssueCacheByKeyAndOrg :one
SELECT *
FROM external_issue_cache
WHERE connection_id = $1
  AND organization_id = $2
  AND upper(external_key) = upper($3)
LIMIT 1;
