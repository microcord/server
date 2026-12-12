-- Developer teams, which can own applications.
CREATE TABLE teams (
    id              BIGINT PRIMARY KEY,
    name            TEXT NOT NULL,
    icon            TEXT,
    owner_user_id   BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- membership_state 1: invited, 2: accepted. role: admin, developer, read_only.
CREATE TABLE team_members (
    team_id          BIGINT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    user_id          BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role             TEXT NOT NULL DEFAULT 'read_only',
    membership_state SMALLINT NOT NULL DEFAULT 1,
    invite_token     TEXT UNIQUE,
    PRIMARY KEY (team_id, user_id)
);
CREATE INDEX team_members_user ON team_members (user_id);

ALTER TABLE applications ADD COLUMN team_id BIGINT REFERENCES teams(id) ON DELETE SET NULL;
CREATE INDEX applications_team ON applications (team_id) WHERE team_id IS NOT NULL;

-- App testers (the OAuth2 allowlist). state 1: invited, 2: accepted.
CREATE TABLE application_testers (
    application_id  BIGINT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    user_id         BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    state           SMALLINT NOT NULL DEFAULT 1,
    token           TEXT NOT NULL UNIQUE,
    PRIMARY KEY (application_id, user_id)
);

-- kind 0: rich presence (OAuth2) asset, 1: application asset (keyed). The image
-- lives at app-assets/{application_id}/{id}.
CREATE TABLE application_assets (
    id              BIGINT PRIMARY KEY,
    application_id  BIGINT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    kind            SMALLINT NOT NULL,
    name            TEXT NOT NULL,
    asset_type      SMALLINT NOT NULL DEFAULT 1,
    visibility      TEXT NOT NULL DEFAULT 'public',
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX application_assets_name ON application_assets (application_id, kind, name);

-- Managed (kind 0) and quick (kind 1) activity links.
CREATE TABLE activity_links (
    link_id         TEXT PRIMARY KEY,
    application_id  BIGINT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    kind            SMALLINT NOT NULL,
    data            JSONB NOT NULL,
    expires_at      TIMESTAMPTZ
);
CREATE INDEX activity_links_app ON activity_links (application_id, kind);

-- Running embedded activities, one per app and channel.
CREATE TABLE activity_instances (
    instance_id     BIGINT PRIMARY KEY,
    application_id  BIGINT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    channel_id      BIGINT NOT NULL,
    guild_id        BIGINT,
    launch_id       BIGINT NOT NULL,
    participants    JSONB NOT NULL DEFAULT '[]'::jsonb,
    UNIQUE (application_id, channel_id)
);
CREATE INDEX activity_instances_channel ON activity_instances (channel_id);

-- A user's linked-role data for an app.
CREATE TABLE application_role_connections (
    application_id    BIGINT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    user_id           BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    platform_name     TEXT,
    platform_username TEXT,
    metadata          JSONB NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (application_id, user_id)
);

-- OAuth2 device flow. approved_by is set once the user says yes; denied once they say no.
CREATE TABLE oauth2_device_codes (
    device_code     TEXT PRIMARY KEY,
    user_code       TEXT NOT NULL UNIQUE,
    application_id  BIGINT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    scopes          TEXT[] NOT NULL,
    approved_by     BIGINT,
    denied          BOOLEAN NOT NULL DEFAULT false,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Provisional accounts made by an app for one of its own users.
CREATE TABLE provisional_accounts (
    application_id  BIGINT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    external_type   TEXT NOT NULL,
    external_id     TEXT NOT NULL,
    user_id         BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (application_id, external_type, external_id)
);

-- PKCE: the challenge a code was issued against (S256 or plain).
ALTER TABLE oauth2_codes ADD COLUMN code_challenge TEXT;
ALTER TABLE oauth2_codes ADD COLUMN code_challenge_method TEXT;
