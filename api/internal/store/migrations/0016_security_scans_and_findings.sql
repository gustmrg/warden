-- +goose Up

CREATE TYPE security_scan_source AS ENUM (
    'sarif',
    'http_tls',
    'zap_baseline',
    'zap_api'
);

CREATE TYPE security_scan_status AS ENUM (
    'queued',
    'running',
    'succeeded',
    'failed',
    'cancelled'
);

CREATE TYPE security_finding_category AS ENUM (
    'dast',
    'sast',
    'secret',
    'misconfig',
    'posture'
);

CREATE TABLE security_scan_run (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    triggered_by_user_id uuid REFERENCES app_user(id) ON DELETE SET NULL,
    source security_scan_source NOT NULL,
    tool_name text DEFAULT '' NOT NULL,
    tool_version text DEFAULT '' NOT NULL,
    status security_scan_status DEFAULT 'succeeded' NOT NULL,
    commit_sha text,
    summary text,
    error_message text,
    findings_total integer DEFAULT 0 NOT NULL,
    findings_new integer DEFAULT 0 NOT NULL,
    findings_resolved integer DEFAULT 0 NOT NULL,
    started_at timestamp with time zone,
    finished_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE security_finding (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    last_scan_run_id uuid REFERENCES security_scan_run(id) ON DELETE SET NULL,
    source security_scan_source NOT NULL,
    tool_name text DEFAULT '' NOT NULL,
    category security_finding_category NOT NULL,
    fingerprint text NOT NULL,
    rule_id text NOT NULL,
    title text NOT NULL,
    description text DEFAULT '' NOT NULL,
    severity severity DEFAULT 'unknown' NOT NULL,
    cwe_id text,
    owasp_category text,
    location text DEFAULT '' NOT NULL,
    method text,
    evidence_redacted text,
    remediation text,
    status finding_status DEFAULT 'open' NOT NULL,
    first_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    resolved_at timestamp with time zone,
    accepted_expires_at timestamp with time zone,
    decided_by text,
    justification text,
    external_issue_url text,
    CONSTRAINT security_finding_project_fingerprint_uidx UNIQUE (project_id, fingerprint)
);

CREATE TABLE security_finding_event (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
    finding_id uuid NOT NULL REFERENCES security_finding(id) ON DELETE CASCADE,
    actor_user_id uuid REFERENCES app_user(id) ON DELETE SET NULL,
    event_type text NOT NULL,
    from_status finding_status,
    to_status finding_status,
    note text,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE INDEX security_scan_run_project_created_idx
    ON security_scan_run (project_id, created_at DESC);
CREATE INDEX security_scan_run_org_status_idx
    ON security_scan_run (organization_id, status);
CREATE INDEX security_finding_project_status_idx
    ON security_finding (project_id, status);
CREATE INDEX security_finding_project_source_tool_idx
    ON security_finding (project_id, source, tool_name);
CREATE INDEX security_finding_org_severity_idx
    ON security_finding (organization_id, severity);
CREATE INDEX security_finding_event_finding_created_idx
    ON security_finding_event (finding_id, created_at DESC);

-- +goose Down

DROP INDEX IF EXISTS security_finding_event_finding_created_idx;
DROP INDEX IF EXISTS security_finding_org_severity_idx;
DROP INDEX IF EXISTS security_finding_project_source_tool_idx;
DROP INDEX IF EXISTS security_finding_project_status_idx;
DROP INDEX IF EXISTS security_scan_run_org_status_idx;
DROP INDEX IF EXISTS security_scan_run_project_created_idx;

DROP TABLE IF EXISTS security_finding_event;
DROP TABLE IF EXISTS security_finding;
DROP TABLE IF EXISTS security_scan_run;

DROP TYPE IF EXISTS security_finding_category;
DROP TYPE IF EXISTS security_scan_status;
DROP TYPE IF EXISTS security_scan_source;
