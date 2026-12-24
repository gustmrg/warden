-- +goose Up

CREATE TYPE integration_provider AS ENUM ('jira', 'linear', 'gitlab');
CREATE TYPE integration_auth_kind AS ENUM ('api_key', 'basic_token', 'oauth2');
CREATE TYPE integration_status AS ENUM ('active', 'error', 'revoked');

CREATE TABLE integration_connection (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
    provider integration_provider NOT NULL,
    auth_kind integration_auth_kind NOT NULL,
    name text NOT NULL,
    base_url text NOT NULL,
    credentials_encrypted text NOT NULL,
    token_hint text NOT NULL,
    config_json jsonb DEFAULT '{}'::jsonb NOT NULL,
    write_enabled boolean DEFAULT false NOT NULL,
    status integration_status DEFAULT 'active' NOT NULL,
    last_tested_at timestamp with time zone,
    last_synced_at timestamp with time zone,
    last_error text,
    revoked_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE INDEX integration_connection_org_idx ON integration_connection (organization_id);
CREATE INDEX integration_connection_org_provider_idx ON integration_connection (organization_id, provider);
CREATE UNIQUE INDEX integration_connection_org_name_idx ON integration_connection (organization_id, lower(name));

-- +goose Down

DROP INDEX IF EXISTS integration_connection_org_name_idx;
DROP INDEX IF EXISTS integration_connection_org_provider_idx;
DROP INDEX IF EXISTS integration_connection_org_idx;
DROP TABLE IF EXISTS integration_connection;

DROP TYPE IF EXISTS integration_status;
DROP TYPE IF EXISTS integration_auth_kind;
DROP TYPE IF EXISTS integration_provider;
