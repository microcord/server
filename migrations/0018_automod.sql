-- AutoMod rules; the rule body is kept as the client sent it, checked.
CREATE TABLE IF NOT EXISTS automod_rules (
    id         BIGINT PRIMARY KEY,
    guild_id   BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    creator_id BIGINT NOT NULL,
    data       JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS automod_rules_guild ON automod_rules (guild_id);
