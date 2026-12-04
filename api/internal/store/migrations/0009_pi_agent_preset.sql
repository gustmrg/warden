-- +goose Up

ALTER TYPE agent_preset ADD VALUE IF NOT EXISTS 'pi';

-- +goose Down

UPDATE agent_profile SET preset = 'custom' WHERE preset = 'pi';

ALTER TYPE agent_preset RENAME TO agent_preset_old;
CREATE TYPE agent_preset AS ENUM ('claude', 'codex', 'opencode', 'gemini', 'custom');
ALTER TABLE agent_profile
    ALTER COLUMN preset TYPE agent_preset
    USING preset::text::agent_preset;
DROP TYPE agent_preset_old;
