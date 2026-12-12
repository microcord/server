CREATE TABLE emojis (
    id          BIGINT PRIMARY KEY,
    guild_id    BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    user_id     BIGINT REFERENCES users(id) ON DELETE SET NULL,
    animated    BOOLEAN NOT NULL DEFAULT false,
    roles       BIGINT[] NOT NULL DEFAULT '{}',
    available   BOOLEAN NOT NULL DEFAULT true
);
CREATE INDEX emojis_guild ON emojis (guild_id);
