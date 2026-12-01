-- +goose Up

ALTER TABLE project
    ADD COLUMN last_pull_error text,
    ADD COLUMN last_pull_attempt_at timestamp with time zone;

-- +goose Down

ALTER TABLE project
    DROP COLUMN IF EXISTS last_pull_attempt_at,
    DROP COLUMN IF EXISTS last_pull_error;
