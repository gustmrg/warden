-- +goose Up

CREATE TYPE git_credential_kind AS ENUM ('token', 'github_app');

-- For GitHub App credentials, token_encrypted holds the App's private key (PEM) and
-- token_hint a non-secret description; installation tokens are minted per use and never stored.
ALTER TABLE git_credential
    ADD COLUMN kind git_credential_kind DEFAULT 'token' NOT NULL,
    ADD COLUMN github_app_id bigint,
    ADD COLUMN github_installation_id bigint,
    ADD COLUMN github_bot_login text,
    ADD COLUMN github_bot_user_id bigint,
    ADD CONSTRAINT git_credential_github_app_fields_check CHECK (
        kind <> 'github_app' OR (
            github_app_id IS NOT NULL
            AND github_installation_id IS NOT NULL
            AND github_bot_login IS NOT NULL
            AND github_bot_user_id IS NOT NULL
        )
    );

-- +goose Down

UPDATE project SET git_credential_id = NULL
WHERE git_credential_id IN (SELECT id FROM git_credential WHERE kind = 'github_app');
UPDATE project SET remediation_git_credential_id = NULL
WHERE remediation_git_credential_id IN (SELECT id FROM git_credential WHERE kind = 'github_app');
DELETE FROM git_credential WHERE kind = 'github_app';

ALTER TABLE git_credential
    DROP CONSTRAINT IF EXISTS git_credential_github_app_fields_check,
    DROP COLUMN IF EXISTS github_bot_user_id,
    DROP COLUMN IF EXISTS github_bot_login,
    DROP COLUMN IF EXISTS github_installation_id,
    DROP COLUMN IF EXISTS github_app_id,
    DROP COLUMN IF EXISTS kind;

DROP TYPE IF EXISTS git_credential_kind;
