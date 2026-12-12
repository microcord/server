-- Moderation metadata a partner SDK app's bot puts on a DM message between two of its users.
CREATE TABLE IF NOT EXISTS dm_moderation_metadata (
    message_id     BIGINT PRIMARY KEY,
    channel_id     BIGINT NOT NULL,
    application_id BIGINT NOT NULL,
    metadata       JSONB NOT NULL,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS dm_moderation_metadata_channel ON dm_moderation_metadata (channel_id);
