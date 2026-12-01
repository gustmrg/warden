-- +goose Up

CREATE TYPE git_access_scope AS ENUM ('read', 'read_write');
CREATE TYPE agent_preset AS ENUM ('claude', 'codex', 'opencode', 'gemini', 'custom');
CREATE TYPE remediation_scope_type AS ENUM ('finding', 'package');
CREATE TYPE remediation_status AS ENUM (
    'queued',
    'cloning',
    'running',
    'verifying',
    'opening_pr',
    'succeeded',
    'failed',
    'cancelled'
);

ALTER TABLE git_credential
    ADD COLUMN access_scope git_access_scope DEFAULT 'read' NOT NULL;

CREATE TABLE agent_profile (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
    name text NOT NULL,
    preset agent_preset NOT NULL,
    cli_binary text NOT NULL,
    model text,
    extra_args jsonb DEFAULT '[]'::jsonb NOT NULL,
    timeout_seconds integer DEFAULT 900 NOT NULL,
    is_default boolean DEFAULT false NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

ALTER TABLE project
    ADD COLUMN remediation_git_credential_id uuid REFERENCES git_credential(id) ON DELETE RESTRICT,
    ADD COLUMN default_agent_profile_id uuid REFERENCES agent_profile(id) ON DELETE SET NULL,
    ADD COLUMN default_base_branch text,
    ADD COLUMN branch_prefix text DEFAULT 'warden/fix-' NOT NULL,
    ADD COLUMN open_pr_as_draft boolean DEFAULT true NOT NULL;

CREATE TABLE remediation_run (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    agent_profile_id uuid REFERENCES agent_profile(id) ON DELETE SET NULL,
    triggered_by_user_id uuid REFERENCES app_user(id) ON DELETE SET NULL,
    scope_type remediation_scope_type NOT NULL,
    package_key text NOT NULL,
    status remediation_status DEFAULT 'queued' NOT NULL,
    prompt_snapshot text NOT NULL,
    base_branch text DEFAULT '' NOT NULL,
    branch_name text DEFAULT '' NOT NULL,
    open_as_draft boolean DEFAULT true NOT NULL,
    workspace_path text,
    commit_sha text,
    pr_url text,
    pr_number integer,
    summary text,
    error_message text,
    log_tail text,
    started_at timestamp with time zone,
    finished_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE remediation_run_finding (
    run_id uuid NOT NULL REFERENCES remediation_run(id) ON DELETE CASCADE,
    finding_id uuid NOT NULL REFERENCES finding(id) ON DELETE CASCADE,
    PRIMARY KEY (run_id, finding_id)
);

CREATE INDEX agent_profile_org_idx ON agent_profile (organization_id);
CREATE UNIQUE INDEX agent_profile_org_default_idx ON agent_profile (organization_id) WHERE is_default = true;
CREATE INDEX project_remediation_git_credential_idx ON project (remediation_git_credential_id) WHERE remediation_git_credential_id IS NOT NULL;
CREATE INDEX project_default_agent_profile_idx ON project (default_agent_profile_id) WHERE default_agent_profile_id IS NOT NULL;
CREATE INDEX remediation_run_project_created_idx ON remediation_run (project_id, created_at DESC);
CREATE INDEX remediation_run_org_status_idx ON remediation_run (organization_id, status);
CREATE UNIQUE INDEX remediation_run_active_pkg_idx
    ON remediation_run (project_id, package_key)
    WHERE status IN ('queued', 'cloning', 'running', 'verifying', 'opening_pr');
CREATE INDEX remediation_run_finding_finding_idx ON remediation_run_finding (finding_id);

-- +goose Down

DROP INDEX IF EXISTS remediation_run_finding_finding_idx;
DROP INDEX IF EXISTS remediation_run_active_pkg_idx;
DROP INDEX IF EXISTS remediation_run_org_status_idx;
DROP INDEX IF EXISTS remediation_run_project_created_idx;
DROP INDEX IF EXISTS project_default_agent_profile_idx;
DROP INDEX IF EXISTS project_remediation_git_credential_idx;
DROP INDEX IF EXISTS agent_profile_org_default_idx;
DROP INDEX IF EXISTS agent_profile_org_idx;

DROP TABLE IF EXISTS remediation_run_finding;
DROP TABLE IF EXISTS remediation_run;

ALTER TABLE project
    DROP COLUMN IF EXISTS open_pr_as_draft,
    DROP COLUMN IF EXISTS branch_prefix,
    DROP COLUMN IF EXISTS default_base_branch,
    DROP COLUMN IF EXISTS default_agent_profile_id,
    DROP COLUMN IF EXISTS remediation_git_credential_id;

DROP TABLE IF EXISTS agent_profile;

ALTER TABLE git_credential
    DROP COLUMN IF EXISTS access_scope;

DROP TYPE IF EXISTS remediation_status;
DROP TYPE IF EXISTS remediation_scope_type;
DROP TYPE IF EXISTS agent_preset;
DROP TYPE IF EXISTS git_access_scope;
