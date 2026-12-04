-- +goose Up

-- Name and model of the agent profile a worker received when it claimed the run, so later
-- profile edits do not rewrite the history of runs that already executed.
ALTER TABLE remediation_run
    ADD COLUMN agent_name text,
    ADD COLUMN agent_model text;

-- +goose Down

ALTER TABLE remediation_run
    DROP COLUMN IF EXISTS agent_model,
    DROP COLUMN IF EXISTS agent_name;
