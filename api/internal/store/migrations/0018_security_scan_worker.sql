-- +goose Up

ALTER TABLE security_scan_run
    ADD COLUMN log_tail text;

CREATE UNIQUE INDEX security_scan_run_active_target_idx
    ON security_scan_run (target_id, source)
    WHERE target_id IS NOT NULL AND status IN ('queued', 'running');

-- +goose Down

DROP INDEX IF EXISTS security_scan_run_active_target_idx;

ALTER TABLE security_scan_run
    DROP COLUMN IF EXISTS log_tail;
