-- +goose Up

CREATE TABLE external_issue_cache (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
    connection_id uuid NOT NULL REFERENCES integration_connection(id) ON DELETE CASCADE,
    provider integration_provider NOT NULL,
    external_id text NOT NULL,
    external_key text NOT NULL,
    url text NOT NULL,
    title text NOT NULL,
    status_name text DEFAULT '' NOT NULL,
    status_category text DEFAULT 'unknown' NOT NULL,
    assignee_name text,
    assignee_email text,
    container_key text DEFAULT '' NOT NULL,
    container_name text DEFAULT '' NOT NULL,
    parent_external_key text,
    remote_links_json jsonb DEFAULT '[]'::jsonb NOT NULL,
    remote_updated_at timestamp with time zone,
    synced_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE UNIQUE INDEX external_issue_cache_conn_key_idx ON external_issue_cache (connection_id, external_key);
CREATE INDEX external_issue_cache_org_provider_idx ON external_issue_cache (organization_id, provider);

-- +goose Down

DROP INDEX IF EXISTS external_issue_cache_org_provider_idx;
DROP INDEX IF EXISTS external_issue_cache_conn_key_idx;
DROP TABLE IF EXISTS external_issue_cache;
