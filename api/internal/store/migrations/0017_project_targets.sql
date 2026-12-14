-- +goose Up

CREATE TYPE target_environment AS ENUM ('staging', 'production');

CREATE TYPE target_scan_profile AS ENUM (
    'http_tls',
    'zap_baseline',
    'zap_api'
);

CREATE TYPE target_verification_method AS ENUM ('dns_txt', 'well_known');

CREATE TABLE project_target (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    name text NOT NULL,
    url text NOT NULL,
    environment target_environment DEFAULT 'staging' NOT NULL,
    scan_profile target_scan_profile DEFAULT 'http_tls' NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    schedule_enabled boolean DEFAULT false NOT NULL,
    openapi_url text,
    auth_config_encrypted text,
    auth_config_hint text,
    verification_token text NOT NULL,
    verification_method target_verification_method,
    verified_at timestamp with time zone,
    last_scanned_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

ALTER TABLE security_scan_run
    ADD COLUMN target_id uuid REFERENCES project_target(id) ON DELETE SET NULL;

ALTER TABLE security_finding
    ADD COLUMN target_id uuid REFERENCES project_target(id) ON DELETE SET NULL;

CREATE INDEX project_target_project_idx ON project_target (project_id, created_at ASC);
CREATE INDEX project_target_scheduled_idx ON project_target (enabled, schedule_enabled) WHERE enabled = true AND schedule_enabled = true;
CREATE INDEX security_scan_run_target_idx ON security_scan_run (target_id) WHERE target_id IS NOT NULL;
CREATE INDEX security_finding_target_idx ON security_finding (target_id) WHERE target_id IS NOT NULL;

-- +goose Down

DROP INDEX IF EXISTS security_finding_target_idx;
DROP INDEX IF EXISTS security_scan_run_target_idx;
DROP INDEX IF EXISTS project_target_scheduled_idx;
DROP INDEX IF EXISTS project_target_project_idx;

ALTER TABLE security_finding DROP COLUMN IF EXISTS target_id;
ALTER TABLE security_scan_run DROP COLUMN IF EXISTS target_id;

DROP TABLE IF EXISTS project_target;

DROP TYPE IF EXISTS target_verification_method;
DROP TYPE IF EXISTS target_scan_profile;
DROP TYPE IF EXISTS target_environment;
