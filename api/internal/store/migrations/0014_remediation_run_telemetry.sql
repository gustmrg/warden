-- +goose Up

-- Snapshot of the CLI preset/binary plus final token usage, CLI-reported USD cost,
-- and whether stored log chunks hit the per-run size cap.
ALTER TABLE remediation_run
    ADD COLUMN agent_preset agent_preset,
    ADD COLUMN agent_cli_binary text,
    ADD COLUMN input_tokens bigint,
    ADD COLUMN output_tokens bigint,
    ADD COLUMN cache_read_tokens bigint,
    ADD COLUMN cache_write_tokens bigint,
    ADD COLUMN total_tokens bigint,
    ADD COLUMN cost_usd double precision,
    ADD COLUMN log_truncated boolean DEFAULT false NOT NULL;

-- +goose Down

ALTER TABLE remediation_run
    DROP COLUMN IF EXISTS log_truncated,
    DROP COLUMN IF EXISTS cost_usd,
    DROP COLUMN IF EXISTS total_tokens,
    DROP COLUMN IF EXISTS cache_write_tokens,
    DROP COLUMN IF EXISTS cache_read_tokens,
    DROP COLUMN IF EXISTS output_tokens,
    DROP COLUMN IF EXISTS input_tokens,
    DROP COLUMN IF EXISTS agent_cli_binary,
    DROP COLUMN IF EXISTS agent_preset;
