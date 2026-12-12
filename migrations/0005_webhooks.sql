CREATE TABLE webhooks (
    id          BIGINT PRIMARY KEY,
    type        SMALLINT NOT NULL DEFAULT 1,
    guild_id    BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    channel_id  BIGINT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    user_id     BIGINT,
    name        TEXT NOT NULL,
    avatar      TEXT,
    token       TEXT NOT NULL
);
CREATE INDEX webhooks_channel ON webhooks (channel_id);
CREATE INDEX webhooks_guild ON webhooks (guild_id);

-- Messages a webhook sent carry its id and the name/avatar used for that message.
ALTER TABLE messages ADD COLUMN webhook_id BIGINT;
ALTER TABLE messages ADD COLUMN author_override JSONB;
