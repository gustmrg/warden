-- +goose Up
CREATE TABLE remediation_run_log_chunk (
    run_id uuid NOT NULL REFERENCES remediation_run(id) ON DELETE CASCADE,
    seq integer NOT NULL,
    content text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    PRIMARY KEY (run_id, seq)
);

-- +goose Down
DROP TABLE IF EXISTS remediation_run_log_chunk;
