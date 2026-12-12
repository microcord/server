-- Notification settings per guild (guild_id 0 = direct messages).
CREATE TABLE user_guild_settings (
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    guild_id    BIGINT NOT NULL,
    data        JSONB NOT NULL DEFAULT '{}'::jsonb,
    version     BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, guild_id)
);

-- Guild settings pages that are stored as given: welcome screen, onboarding,
-- member verification, widget.
CREATE TABLE guild_documents (
    guild_id    BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,
    data        JSONB NOT NULL,
    PRIMARY KEY (guild_id, kind)
);

-- Bookmarked messages.
CREATE TABLE saved_messages (
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    channel_id  BIGINT NOT NULL,
    message_id  BIGINT NOT NULL,
    saved_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, message_id)
);

-- Voice channel status text ("Playing chess").
ALTER TABLE channels ADD COLUMN IF NOT EXISTS voice_status TEXT;
