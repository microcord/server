-- Developer applications, their bots, slash commands and interactions.
CREATE TABLE applications (
    id                          BIGINT PRIMARY KEY,
    owner_id                    BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name                        TEXT NOT NULL,
    description                 TEXT NOT NULL DEFAULT '',
    icon                        TEXT,
    bot_user_id                 BIGINT UNIQUE REFERENCES users(id) ON DELETE SET NULL,
    bot_public                  BOOLEAN NOT NULL DEFAULT TRUE,
    bot_require_code_grant      BOOLEAN NOT NULL DEFAULT FALSE,
    flags                       BIGINT NOT NULL DEFAULT 0,
    interactions_endpoint_url   TEXT,
    verify_key                  TEXT NOT NULL,
    signing_key                 BYTEA NOT NULL,
    secret                      TEXT NOT NULL,
    -- redirect_uris, tags, URLs, install_params, integration_types_config and the like.
    settings                    JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX applications_owner ON applications (owner_id);

CREATE TABLE application_commands (
    id              BIGINT PRIMARY KEY,
    application_id  BIGINT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    guild_id        BIGINT REFERENCES guilds(id) ON DELETE CASCADE,
    type            SMALLINT NOT NULL DEFAULT 1,
    name            TEXT NOT NULL,
    data            JSONB NOT NULL,
    version         BIGINT NOT NULL
);
CREATE UNIQUE INDEX application_commands_name ON application_commands (application_id, COALESCE(guild_id, 0), type, name);
CREATE INDEX application_commands_guild ON application_commands (guild_id) WHERE guild_id IS NOT NULL;

-- Per-guild overwrites; command_id is the application id for app-wide ones.
CREATE TABLE application_command_permissions (
    guild_id        BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    application_id  BIGINT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    command_id      BIGINT NOT NULL,
    permissions     JSONB NOT NULL,
    PRIMARY KEY (guild_id, command_id)
);

-- kind 0: installed in guild target_id; kind 1: installed by user target_id.
CREATE TABLE application_installs (
    application_id  BIGINT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    kind            SMALLINT NOT NULL,
    target_id       BIGINT NOT NULL,
    installer_id    BIGINT NOT NULL,
    scopes          TEXT[] NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (application_id, kind, target_id)
);
CREATE INDEX application_installs_target ON application_installs (kind, target_id);

CREATE TABLE interactions (
    id                  BIGINT PRIMARY KEY,
    application_id      BIGINT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    type                SMALLINT NOT NULL,
    token               TEXT NOT NULL UNIQUE,
    user_id             BIGINT NOT NULL,
    guild_id            BIGINT,
    channel_id          BIGINT NOT NULL,
    context             SMALLINT NOT NULL DEFAULT 0,
    nonce               TEXT,
    source_message_id   BIGINT,
    data                JSONB NOT NULL,
    -- NULL until answered; -1 when it timed out.
    callback_type       SMALLINT,
    response_message_id BIGINT,
    modal               JSONB,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX interactions_created ON interactions (created_at);

-- Ephemeral replies live only here, never in a channel's history.
CREATE TABLE ephemeral_messages (
    id              BIGINT PRIMARY KEY,
    interaction_id  BIGINT NOT NULL REFERENCES interactions(id) ON DELETE CASCADE,
    user_id         BIGINT NOT NULL,
    channel_id      BIGINT NOT NULL,
    data            JSONB NOT NULL
);

ALTER TABLE messages ADD COLUMN extra JSONB;
ALTER TABLE roles ADD COLUMN tags JSONB;

-- OAuth2 authorization codes and the grants they turn into.
CREATE TABLE oauth2_codes (
    code            TEXT PRIMARY KEY,
    application_id  BIGINT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    user_id         BIGINT NOT NULL,
    scopes          TEXT[] NOT NULL,
    redirect_uri    TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE oauth2_grants (
    id              BIGINT PRIMARY KEY,
    application_id  BIGINT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    user_id         BIGINT,
    scopes          TEXT[] NOT NULL,
    access_token    TEXT NOT NULL UNIQUE,
    refresh_token   TEXT UNIQUE,
    expires_at      TIMESTAMPTZ NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX oauth2_grants_user ON oauth2_grants (user_id);
