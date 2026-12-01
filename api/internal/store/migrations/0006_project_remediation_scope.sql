-- +goose Up

ALTER TYPE remediation_scope_type ADD VALUE IF NOT EXISTS 'project';

-- +goose Down

DELETE FROM remediation_run WHERE scope_type = 'project';

ALTER TYPE remediation_scope_type RENAME TO remediation_scope_type_old;
CREATE TYPE remediation_scope_type AS ENUM ('finding', 'package');
ALTER TABLE remediation_run
    ALTER COLUMN scope_type TYPE remediation_scope_type
    USING scope_type::text::remediation_scope_type;
DROP TYPE remediation_scope_type_old;
