-- Notification center items (friend requests and the like) and dismissed recent mentions.
CREATE TABLE notification_items (
    id              BIGINT PRIMARY KEY,
    user_id         BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    type            TEXT NOT NULL,
    other_user_id   BIGINT REFERENCES users(id) ON DELETE CASCADE,
    guild_id        BIGINT,
    channel_id      BIGINT,
    message_id      BIGINT,
    item_enum       SMALLINT,
    body            TEXT NOT NULL DEFAULT '',
    deeplink        TEXT NOT NULL DEFAULT '',
    icon_name       TEXT,
    acked           BOOLEAN NOT NULL DEFAULT FALSE,
    completed       BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX notification_items_user ON notification_items (user_id, id DESC);

CREATE TABLE mention_dismissals (
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    message_id  BIGINT NOT NULL,
    PRIMARY KEY (user_id, message_id)
);

CREATE INDEX messages_mentions ON messages USING GIN (mentions);
