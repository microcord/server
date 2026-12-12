-- Lobbies: app-managed groups of users with a text chat and an optional linked guild channel.
CREATE TABLE lobbies (
    id                   BIGINT PRIMARY KEY,
    application_id       BIGINT NOT NULL,
    secret               TEXT,
    metadata             JSONB,
    flags                INTEGER NOT NULL DEFAULT 0,
    idle_timeout_seconds INTEGER NOT NULL DEFAULT 300,
    linked_channel_id    BIGINT UNIQUE REFERENCES channels(id) ON DELETE SET NULL,
    linked_by            BIGINT,
    linked_at            TIMESTAMPTZ,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX lobbies_secret ON lobbies (application_id, secret) WHERE secret IS NOT NULL;

CREATE TABLE lobby_members (
    lobby_id BIGINT NOT NULL REFERENCES lobbies(id) ON DELETE CASCADE,
    user_id  BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    metadata JSONB,
    flags    INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (lobby_id, user_id)
);
CREATE INDEX lobby_members_user ON lobby_members (user_id);

CREATE TABLE lobby_messages (
    id                  BIGINT PRIMARY KEY,
    lobby_id            BIGINT NOT NULL REFERENCES lobbies(id) ON DELETE CASCADE,
    author_id           BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    content             TEXT NOT NULL,
    metadata            JSONB,
    moderation_metadata JSONB,
    edited_at           TIMESTAMPTZ
);
CREATE INDEX lobby_messages_lobby ON lobby_messages (lobby_id, id DESC);
