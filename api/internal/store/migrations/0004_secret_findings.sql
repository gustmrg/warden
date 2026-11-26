-- +goose Up

CREATE TYPE secret_status AS ENUM ('open', 'rotated', 'false_positive');

-- The fingerprint key itself is never stored: it lives only in the CI of the
-- organization's repositories. Warden only tracks which version is current.
ALTER TABLE organization
    ADD COLUMN secret_key_version integer DEFAULT 0 NOT NULL,
    ADD COLUMN secret_key_created_at timestamp with time zone;

CREATE TABLE secret_finding (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    fingerprint text NOT NULL,
    key_version integer NOT NULL,
    scanner text NOT NULL,
    rule_id text NOT NULL,
    description text,
    file_path text NOT NULL,
    line integer,
    commit_sha text NOT NULL,
    branch text,
    verified boolean,
    status secret_status DEFAULT 'open' NOT NULL,
    first_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    decided_by text,
    justification text,
    decided_at timestamp with time zone,
    UNIQUE (project_id, fingerprint)
);

CREATE TABLE secret_finding_event (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
    secret_finding_id uuid NOT NULL REFERENCES secret_finding(id) ON DELETE CASCADE,
    actor_user_id uuid REFERENCES app_user(id) ON DELETE SET NULL,
    event_type text NOT NULL,
    from_status secret_status,
    to_status secret_status,
    note text,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE secret_exception (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    kind text NOT NULL CHECK (kind IN ('path', 'rule', 'fingerprint')),
    value text NOT NULL,
    note text,
    created_by text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    UNIQUE (project_id, kind, value)
);

CREATE INDEX secret_finding_org_status_idx ON secret_finding (organization_id, status);
CREATE INDEX secret_finding_org_fingerprint_idx ON secret_finding (organization_id, fingerprint);
CREATE INDEX secret_finding_event_finding_idx ON secret_finding_event (secret_finding_id, created_at);

-- +goose Down

DROP INDEX IF EXISTS secret_finding_event_finding_idx;
DROP INDEX IF EXISTS secret_finding_org_fingerprint_idx;
DROP INDEX IF EXISTS secret_finding_org_status_idx;
DROP TABLE IF EXISTS secret_exception;
DROP TABLE IF EXISTS secret_finding_event;
DROP TABLE IF EXISTS secret_finding;
ALTER TABLE organization
    DROP COLUMN IF EXISTS secret_key_created_at,
    DROP COLUMN IF EXISTS secret_key_version;
DROP TYPE IF EXISTS secret_status;
