-- +goose Up

CREATE TYPE collection_mode AS ENUM ('push', 'pull');
CREATE TYPE finding_status AS ENUM ('open', 'resolved', 'accepted', 'not_applicable', 'withdrawn');
CREATE TYPE severity AS ENUM ('critical', 'high', 'medium', 'low', 'unknown');
CREATE TYPE channel_type AS ENUM ('discord');

CREATE TABLE organization (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    name text NOT NULL,
    default_sla_days_json jsonb DEFAULT '{"kev":7,"critical":15,"high":30,"medium":90,"low":null}'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE client_group (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
    name text NOT NULL,
    sla_days_override_json jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE project (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
    group_id uuid NOT NULL REFERENCES client_group(id) ON DELETE CASCADE,
    name text NOT NULL,
    collection_mode collection_mode DEFAULT 'push' NOT NULL,
    scan_interval_hours integer DEFAULT 12 NOT NULL,
    stale_after_days integer DEFAULT 14,
    private_package_patterns jsonb DEFAULT '[]'::jsonb NOT NULL,
    repo_ref text,
    last_evaluated_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE ingest_token (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    project_id uuid NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    name text DEFAULT 'default' NOT NULL,
    token_prefix text NOT NULL,
    token_hash text NOT NULL,
    expires_at timestamp with time zone,
    revoked_at timestamp with time zone,
    last_used_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE snapshot (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    commit_sha text NOT NULL,
    content_hash text NOT NULL,
    source text DEFAULT 'cyclonedx' NOT NULL,
    received_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE package_version (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    purl text NOT NULL,
    ecosystem text NOT NULL,
    name text NOT NULL,
    version text NOT NULL
);

CREATE TABLE snapshot_component (
    snapshot_id uuid NOT NULL REFERENCES snapshot(id) ON DELETE CASCADE,
    package_version_id uuid NOT NULL REFERENCES package_version(id) ON DELETE CASCADE,
    is_direct boolean DEFAULT false NOT NULL,
    is_dev boolean DEFAULT false NOT NULL,
    manifest_path text DEFAULT '' NOT NULL,
    introduced_by text,
    PRIMARY KEY (snapshot_id, package_version_id, manifest_path)
);

CREATE TABLE advisory (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    canonical_id text NOT NULL,
    aliases jsonb DEFAULT '[]'::jsonb NOT NULL,
    title text DEFAULT '' NOT NULL,
    summary text DEFAULT '' NOT NULL,
    severity severity DEFAULT 'unknown' NOT NULL,
    cvss_vector text,
    cvss_score real,
    epss real,
    in_kev boolean DEFAULT false NOT NULL,
    published_at timestamp with time zone,
    modified_at timestamp with time zone NOT NULL,
    withdrawn_at timestamp with time zone,
    source text DEFAULT 'osv' NOT NULL,
    source_url text,
    license text,
    raw jsonb
);

CREATE TABLE package_advisory (
    package_version_id uuid NOT NULL REFERENCES package_version(id) ON DELETE CASCADE,
    advisory_id uuid NOT NULL REFERENCES advisory(id) ON DELETE CASCADE,
    fixed_version text,
    PRIMARY KEY (package_version_id, advisory_id)
);

CREATE TABLE finding (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    package_key text NOT NULL,
    package_version_id uuid NOT NULL REFERENCES package_version(id) ON DELETE RESTRICT,
    canonical_advisory_id text NOT NULL,
    advisory_id uuid NOT NULL REFERENCES advisory(id) ON DELETE RESTRICT,
    status finding_status DEFAULT 'open' NOT NULL,
    first_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    resolved_at timestamp with time zone,
    due_at timestamp with time zone,
    accepted_expires_at timestamp with time zone,
    decided_by text,
    justification text,
    external_issue_url text
);

CREATE TABLE finding_event (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
    finding_id uuid NOT NULL REFERENCES finding(id) ON DELETE CASCADE,
    event_type text NOT NULL,
    from_status finding_status,
    to_status finding_status,
    note text,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE notification_channel (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
    type channel_type NOT NULL,
    name text NOT NULL,
    webhook_url_encrypted text NOT NULL,
    target_hint text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE alert_rule (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
    project_id uuid REFERENCES project(id) ON DELETE CASCADE,
    channel_id uuid NOT NULL REFERENCES notification_channel(id) ON DELETE RESTRICT,
    min_severity severity DEFAULT 'critical' NOT NULL,
    include_kev boolean DEFAULT true NOT NULL,
    include_dev boolean DEFAULT false NOT NULL,
    notify_onboarding boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE alert_delivery (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    channel_id uuid NOT NULL REFERENCES notification_channel(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    message jsonb NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    next_attempt_at timestamp with time zone DEFAULT now()
);

CREATE TABLE source_sync (
    source text PRIMARY KEY NOT NULL,
    last_synced_at timestamp with time zone NOT NULL,
    cursor text
);

CREATE UNIQUE INDEX advisory_canonical_id_idx ON advisory (canonical_id);
CREATE INDEX client_group_org_idx ON client_group (organization_id);
CREATE UNIQUE INDEX finding_unique_idx ON finding (project_id, package_key, canonical_advisory_id);
CREATE INDEX finding_org_status_idx ON finding (organization_id, status);
CREATE INDEX finding_project_status_idx ON finding (project_id, status);
CREATE INDEX finding_event_finding_idx ON finding_event (finding_id, created_at);
CREATE UNIQUE INDEX ingest_token_hash_idx ON ingest_token (token_hash);
CREATE INDEX ingest_token_project_idx ON ingest_token (project_id);
CREATE INDEX package_advisory_adv_idx ON package_advisory (advisory_id);
CREATE UNIQUE INDEX package_version_purl_idx ON package_version (purl);
CREATE INDEX package_version_eco_name_idx ON package_version (ecosystem, name);
CREATE INDEX project_org_idx ON project (organization_id);
CREATE INDEX project_group_idx ON project (group_id);
CREATE INDEX snapshot_project_received_idx ON snapshot (project_id, received_at);
CREATE INDEX snapshot_org_idx ON snapshot (organization_id);
CREATE INDEX snapshot_component_pkg_idx ON snapshot_component (package_version_id);
CREATE INDEX notification_channel_org_idx ON notification_channel (organization_id);
CREATE INDEX alert_rule_org_idx ON alert_rule (organization_id);
CREATE INDEX alert_rule_project_idx ON alert_rule (project_id);
CREATE INDEX alert_delivery_due_idx ON alert_delivery (next_attempt_at);

-- +goose Down

DROP TABLE IF EXISTS source_sync;
DROP TABLE IF EXISTS alert_delivery;
DROP TABLE IF EXISTS alert_rule;
DROP TABLE IF EXISTS notification_channel;
DROP TABLE IF EXISTS finding_event;
DROP TABLE IF EXISTS finding;
DROP TABLE IF EXISTS package_advisory;
DROP TABLE IF EXISTS advisory;
DROP TABLE IF EXISTS snapshot_component;
DROP TABLE IF EXISTS package_version;
DROP TABLE IF EXISTS snapshot;
DROP TABLE IF EXISTS ingest_token;
DROP TABLE IF EXISTS project;
DROP TABLE IF EXISTS client_group;
DROP TABLE IF EXISTS organization;

DROP TYPE IF EXISTS channel_type;
DROP TYPE IF EXISTS severity;
DROP TYPE IF EXISTS finding_status;
DROP TYPE IF EXISTS collection_mode;
