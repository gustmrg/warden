-- +goose Up

-- Kept out of app_user so the activity marker does not widen every user query.
CREATE TABLE user_activity_seen (
    user_id uuid PRIMARY KEY NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
    seen_at timestamp with time zone NOT NULL
);

CREATE INDEX finding_event_created_idx ON finding_event (created_at DESC, id DESC);

-- +goose Down

DROP INDEX IF EXISTS finding_event_created_idx;
DROP TABLE IF EXISTS user_activity_seen;
