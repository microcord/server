-- Core schema. All IDs are snowflakes stored as BIGINT.

CREATE TABLE users (
    id                  BIGINT PRIMARY KEY,
    username            TEXT NOT NULL,
    discriminator       SMALLINT NOT NULL DEFAULT 0,
    global_name         TEXT,
    avatar              TEXT,
    banner              TEXT,
    accent_color        INTEGER,
    bio                 TEXT NOT NULL DEFAULT '',
    pronouns            TEXT NOT NULL DEFAULT '',
    email               TEXT,
    phone               TEXT,
    password_hash       TEXT,
    verified            BOOLEAN NOT NULL DEFAULT FALSE,
    mfa_enabled         BOOLEAN NOT NULL DEFAULT FALSE,
    flags               BIGINT NOT NULL DEFAULT 0,
    premium_type        SMALLINT NOT NULL DEFAULT 0,
    bot                 BOOLEAN NOT NULL DEFAULT FALSE,
    system              BOOLEAN NOT NULL DEFAULT FALSE,
    locale              TEXT NOT NULL DEFAULT 'en-US',
    date_of_birth       DATE,
    disabled            BOOLEAN NOT NULL DEFAULT FALSE,
    deleted             BOOLEAN NOT NULL DEFAULT FALSE,
    -- Tokens issued before this moment are rejected (logout everywhere, password change).
    tokens_valid_after  TIMESTAMPTZ NOT NULL DEFAULT to_timestamp(0),
    settings            JSONB NOT NULL DEFAULT '{}'::jsonb,
    settings_proto      TEXT NOT NULL DEFAULT '',
    settings_version    INTEGER NOT NULL DEFAULT 0,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX users_username_unique ON users (lower(username), discriminator);
CREATE UNIQUE INDEX users_email_unique ON users (lower(email)) WHERE email IS NOT NULL;

CREATE TABLE guilds (
    id                              BIGINT PRIMARY KEY,
    name                            TEXT NOT NULL,
    icon                            TEXT,
    banner                          TEXT,
    splash                          TEXT,
    discovery_splash                TEXT,
    description                     TEXT,
    owner_id                        BIGINT NOT NULL REFERENCES users(id),
    afk_channel_id                  BIGINT,
    afk_timeout                     INTEGER NOT NULL DEFAULT 300,
    verification_level              SMALLINT NOT NULL DEFAULT 0,
    default_message_notifications   SMALLINT NOT NULL DEFAULT 0,
    explicit_content_filter         SMALLINT NOT NULL DEFAULT 0,
    mfa_level                       SMALLINT NOT NULL DEFAULT 0,
    nsfw_level                      SMALLINT NOT NULL DEFAULT 0,
    premium_tier                    SMALLINT NOT NULL DEFAULT 0,
    system_channel_id               BIGINT,
    system_channel_flags            INTEGER NOT NULL DEFAULT 0,
    rules_channel_id                BIGINT,
    public_updates_channel_id       BIGINT,
    safety_alerts_channel_id        BIGINT,
    preferred_locale                TEXT NOT NULL DEFAULT 'en-US',
    vanity_url_code                 TEXT,
    features                        TEXT[] NOT NULL DEFAULT '{}',
    max_members                     INTEGER NOT NULL DEFAULT 500000,
    premium_progress_bar_enabled    BOOLEAN NOT NULL DEFAULT FALSE,
    -- Bumped on every change so clients can cache (client state v2).
    version                         BIGINT NOT NULL DEFAULT 0,
    created_at                      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE roles (
    id              BIGINT PRIMARY KEY,
    guild_id        BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    color           INTEGER NOT NULL DEFAULT 0,
    hoist           BOOLEAN NOT NULL DEFAULT FALSE,
    icon            TEXT,
    unicode_emoji   TEXT,
    position        INTEGER NOT NULL DEFAULT 0,
    permissions     BIGINT NOT NULL DEFAULT 0,
    managed         BOOLEAN NOT NULL DEFAULT FALSE,
    mentionable     BOOLEAN NOT NULL DEFAULT FALSE,
    flags           INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX roles_guild ON roles (guild_id);

CREATE TABLE channels (
    id                      BIGINT PRIMARY KEY,
    type                    SMALLINT NOT NULL,
    guild_id                BIGINT REFERENCES guilds(id) ON DELETE CASCADE,
    position                INTEGER NOT NULL DEFAULT 0,
    name                    TEXT,
    topic                   TEXT,
    nsfw                    BOOLEAN NOT NULL DEFAULT FALSE,
    last_message_id         BIGINT,
    last_pin_timestamp      TIMESTAMPTZ,
    bitrate                 INTEGER,
    user_limit              INTEGER,
    rate_limit_per_user     INTEGER NOT NULL DEFAULT 0,
    parent_id               BIGINT,
    owner_id                BIGINT,
    icon                    TEXT,
    flags                   INTEGER NOT NULL DEFAULT 0,
    -- [{"id": "...", "type": 0|1, "allow": "...", "deny": "..."}]
    permission_overwrites   JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX channels_guild ON channels (guild_id);

CREATE TABLE channel_recipients (
    channel_id  BIGINT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (channel_id, user_id)
);
CREATE INDEX channel_recipients_user ON channel_recipients (user_id);

CREATE TABLE members (
    guild_id                        BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    user_id                         BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    nick                            TEXT,
    avatar                          TEXT,
    banner                          TEXT,
    bio                             TEXT NOT NULL DEFAULT '',
    roles                           BIGINT[] NOT NULL DEFAULT '{}',
    joined_at                       TIMESTAMPTZ NOT NULL DEFAULT now(),
    premium_since                   TIMESTAMPTZ,
    deaf                            BOOLEAN NOT NULL DEFAULT FALSE,
    mute                            BOOLEAN NOT NULL DEFAULT FALSE,
    pending                         BOOLEAN NOT NULL DEFAULT FALSE,
    communication_disabled_until    TIMESTAMPTZ,
    flags                           INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (guild_id, user_id)
);
CREATE INDEX members_user ON members (user_id);

CREATE TABLE messages (
    id                  BIGINT PRIMARY KEY,
    channel_id          BIGINT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    guild_id            BIGINT,
    author_id           BIGINT NOT NULL,
    content             TEXT NOT NULL DEFAULT '',
    edited_timestamp    TIMESTAMPTZ,
    tts                 BOOLEAN NOT NULL DEFAULT FALSE,
    mention_everyone    BOOLEAN NOT NULL DEFAULT FALSE,
    mentions            BIGINT[] NOT NULL DEFAULT '{}',
    mention_roles       BIGINT[] NOT NULL DEFAULT '{}',
    type                SMALLINT NOT NULL DEFAULT 0,
    flags               INTEGER NOT NULL DEFAULT 0,
    pinned              BOOLEAN NOT NULL DEFAULT FALSE,
    nonce               TEXT,
    embeds              JSONB NOT NULL DEFAULT '[]'::jsonb,
    attachments         JSONB NOT NULL DEFAULT '[]'::jsonb,
    components          JSONB NOT NULL DEFAULT '[]'::jsonb,
    message_reference   JSONB
);
CREATE INDEX messages_channel_id ON messages (channel_id, id DESC);

CREATE TABLE invites (
    code        TEXT PRIMARY KEY,
    guild_id    BIGINT REFERENCES guilds(id) ON DELETE CASCADE,
    channel_id  BIGINT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    inviter_id  BIGINT REFERENCES users(id) ON DELETE SET NULL,
    max_age     INTEGER NOT NULL DEFAULT 86400,
    max_uses    INTEGER NOT NULL DEFAULT 0,
    uses        INTEGER NOT NULL DEFAULT 0,
    temporary   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ
);
CREATE INDEX invites_guild ON invites (guild_id);

CREATE TABLE read_states (
    user_id             BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    channel_id          BIGINT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    last_message_id     BIGINT NOT NULL DEFAULT 0,
    mention_count       INTEGER NOT NULL DEFAULT 0,
    last_pin_timestamp  TIMESTAMPTZ,
    PRIMARY KEY (user_id, channel_id)
);

CREATE TABLE relationships (
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target_id   BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    type        SMALLINT NOT NULL,
    nickname    TEXT,
    since       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, target_id)
);

CREATE TABLE bans (
    guild_id    BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    user_id     BIGINT NOT NULL,
    reason      TEXT,
    PRIMARY KEY (guild_id, user_id)
);

-- Instance settings an admin can change at runtime (key/value).
CREATE TABLE instance_settings (
    key     TEXT PRIMARY KEY,
    value   JSONB NOT NULL
);
