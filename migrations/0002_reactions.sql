CREATE TABLE reactions (
    message_id  BIGINT NOT NULL,
    channel_id  BIGINT NOT NULL,
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    -- The custom emoji's id, or the unicode emoji itself.
    emoji_key   TEXT NOT NULL,
    emoji_id    BIGINT,
    emoji_name  TEXT NOT NULL,
    burst       BOOLEAN NOT NULL DEFAULT false,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (message_id, emoji_key, user_id)
);
CREATE INDEX reactions_message ON reactions (message_id, created_at);
