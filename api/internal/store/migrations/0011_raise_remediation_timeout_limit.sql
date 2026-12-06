-- +goose Up

ALTER TABLE project
    DROP CONSTRAINT project_remediation_timeout_seconds_check,
    ADD CONSTRAINT project_remediation_timeout_seconds_check
        CHECK (remediation_timeout_seconds BETWEEN 60 AND 86400);

-- +goose Down

UPDATE project SET remediation_timeout_seconds = 3600 WHERE remediation_timeout_seconds > 3600;

ALTER TABLE project
    DROP CONSTRAINT project_remediation_timeout_seconds_check,
    ADD CONSTRAINT project_remediation_timeout_seconds_check
        CHECK (remediation_timeout_seconds BETWEEN 60 AND 3600);
