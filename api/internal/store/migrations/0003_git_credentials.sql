-- +goose Up

CREATE TABLE git_credential (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
    provider text DEFAULT 'github' NOT NULL,
    name text NOT NULL,
    token_encrypted text NOT NULL,
    token_hint text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

ALTER TABLE project
    ADD COLUMN git_credential_id uuid REFERENCES git_credential(id) ON DELETE RESTRICT;

CREATE INDEX git_credential_org_idx ON git_credential (organization_id);
CREATE INDEX project_git_credential_idx ON project (git_credential_id) WHERE git_credential_id IS NOT NULL;

-- +goose Down

DROP INDEX IF EXISTS project_git_credential_idx;
DROP INDEX IF EXISTS git_credential_org_idx;
ALTER TABLE project DROP COLUMN IF EXISTS git_credential_id;
DROP TABLE IF EXISTS git_credential;
