-- +goose Up

ALTER TABLE project
    ADD COLUMN remediation_timeout_seconds integer
        CHECK (remediation_timeout_seconds BETWEEN 60 AND 3600);

-- +goose Down

ALTER TABLE project
    DROP COLUMN IF EXISTS remediation_timeout_seconds;
