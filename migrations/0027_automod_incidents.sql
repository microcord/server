-- Mention raids AutoMod detected, and how long mentions stay restricted.
CREATE TABLE automod_incidents (
    guild_id            BIGINT PRIMARY KEY REFERENCES guilds(id) ON DELETE CASCADE,
    raid_detected_at    TIMESTAMPTZ NOT NULL,
    mention_raid_until  TIMESTAMPTZ NOT NULL
);
