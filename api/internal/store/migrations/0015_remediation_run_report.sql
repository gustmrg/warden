-- +goose Up

-- Structured post-run report (agent report, git diff numstat, Trivy verification note) so run
-- details stay inspectable inside Warden even for runs that do not open a pull request.
ALTER TABLE remediation_run
    ADD COLUMN report_json jsonb;

-- +goose Down

ALTER TABLE remediation_run
    DROP COLUMN IF EXISTS report_json;
