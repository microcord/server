-- Guild templates: a snapshot of a guild's settings, roles and channels that new
-- guilds can be created from. One template per guild, like Discord.
CREATE TABLE guild_templates (
    code            TEXT PRIMARY KEY,
    guild_id        BIGINT NOT NULL UNIQUE REFERENCES guilds(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    description     TEXT,
    usage_count     INTEGER NOT NULL DEFAULT 0,
    creator_id      BIGINT NOT NULL,
    serialized      JSONB NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Per-user thread mute settings (PATCH /channels/{id}/thread-members/@me/settings).
ALTER TABLE thread_members
    ADD COLUMN muted BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN mute_config JSONB;
