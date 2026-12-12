-- Guild soundboard sounds; the audio itself lives in storage under soundboard-sounds/{id}.
CREATE TABLE IF NOT EXISTS soundboard_sounds (
    sound_id   BIGINT PRIMARY KEY,
    guild_id   BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    volume     DOUBLE PRECISION NOT NULL DEFAULT 1,
    emoji_id   BIGINT,
    emoji_name TEXT,
    user_id    BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS soundboard_sounds_guild ON soundboard_sounds (guild_id);

-- Live stages: one per stage channel while it is running.
CREATE TABLE IF NOT EXISTS stage_instances (
    id                       BIGINT PRIMARY KEY,
    guild_id                 BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    channel_id               BIGINT NOT NULL UNIQUE REFERENCES channels(id) ON DELETE CASCADE,
    topic                    TEXT NOT NULL,
    privacy_level            INT NOT NULL DEFAULT 2,
    guild_scheduled_event_id BIGINT
);
CREATE INDEX IF NOT EXISTS stage_instances_guild ON stage_instances (guild_id);
