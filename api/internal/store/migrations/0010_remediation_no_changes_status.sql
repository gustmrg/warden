-- +goose Up

ALTER TYPE remediation_status ADD VALUE IF NOT EXISTS 'no_changes';

-- +goose Down

UPDATE remediation_run
SET status = 'failed',
    error_message = COALESCE(error_message, 'agent completed without modifying any repository files')
WHERE status = 'no_changes';

DROP INDEX IF EXISTS remediation_run_active_pkg_idx;
ALTER TABLE remediation_run ALTER COLUMN status DROP DEFAULT;

ALTER TYPE remediation_status RENAME TO remediation_status_old;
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
ALTER TABLE remediation_run
    ALTER COLUMN status TYPE remediation_status
    USING status::text::remediation_status;
DROP TYPE remediation_status_old;

ALTER TABLE remediation_run ALTER COLUMN status SET DEFAULT 'queued';
CREATE UNIQUE INDEX remediation_run_active_pkg_idx
    ON remediation_run (project_id, package_key)
    WHERE status IN ('queued', 'cloning', 'running', 'verifying', 'opening_pr');
