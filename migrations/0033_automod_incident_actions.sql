-- Paused invites/DMs and raid times shown on the guild, and which message an AutoMod alert is about.
ALTER TABLE guilds ADD COLUMN incidents_data JSONB;

CREATE TABLE automod_alert_sources (
    alert_message_id BIGINT PRIMARY KEY,
    guild_id         BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    channel_id       BIGINT NOT NULL,
    message_id       BIGINT NOT NULL
);
