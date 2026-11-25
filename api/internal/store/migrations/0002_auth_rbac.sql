-- +goose Up

CREATE TYPE user_role AS ENUM ('admin', 'maintainer', 'reader');
CREATE TYPE role_scope_type AS ENUM ('organization', 'group', 'project');

CREATE TABLE app_user (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
    email text NOT NULL,
    name text DEFAULT '' NOT NULL,
    avatar_url text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_login_at timestamp with time zone
);

CREATE TABLE user_identity (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
    provider text NOT NULL,
    provider_subject text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE role_assignment (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
    role user_role NOT NULL,
    scope_type role_scope_type NOT NULL,
    scope_id uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT role_assignment_admin_org_only CHECK (role <> 'admin' OR scope_type = 'organization')
);

CREATE TABLE user_session (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
    token_hash text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    user_agent text
);

CREATE TABLE user_api_token (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
    name text NOT NULL,
    token_prefix text NOT NULL,
    token_hash text NOT NULL,
    scopes jsonb DEFAULT '["read"]'::jsonb NOT NULL,
    expires_at timestamp with time zone,
    revoked_at timestamp with time zone,
    last_used_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

ALTER TABLE finding_event
    ADD COLUMN actor_user_id uuid REFERENCES app_user(id) ON DELETE SET NULL;

CREATE UNIQUE INDEX app_user_org_email_idx ON app_user (organization_id, lower(email));
CREATE UNIQUE INDEX user_identity_provider_sub_idx ON user_identity (provider, provider_subject);
CREATE INDEX user_identity_user_idx ON user_identity (user_id);
CREATE UNIQUE INDEX role_assignment_unique_idx ON role_assignment (user_id, scope_type, scope_id);
CREATE INDEX role_assignment_org_idx ON role_assignment (organization_id);
CREATE INDEX role_assignment_scope_idx ON role_assignment (scope_type, scope_id);
CREATE UNIQUE INDEX user_session_token_hash_idx ON user_session (token_hash);
CREATE INDEX user_session_user_idx ON user_session (user_id);
CREATE UNIQUE INDEX user_api_token_hash_idx ON user_api_token (token_hash);
CREATE INDEX user_api_token_user_idx ON user_api_token (user_id);

-- +goose Down

ALTER TABLE finding_event DROP COLUMN IF EXISTS actor_user_id;

DROP TABLE IF EXISTS user_api_token;
DROP TABLE IF EXISTS user_session;
DROP TABLE IF EXISTS role_assignment;
DROP TABLE IF EXISTS user_identity;
DROP TABLE IF EXISTS app_user;

DROP TYPE IF EXISTS role_scope_type;
DROP TYPE IF EXISTS user_role;
