-- Reports (all API versions) and their staged message snapshots, plus email codes for
-- reports made without an account. Nothing reviews them; operators read this table.
CREATE TABLE reports (
    id           BIGINT PRIMARY KEY,
    reporter_id  BIGINT REFERENCES users(id) ON DELETE SET NULL,
    reporter_email TEXT,
    kind         TEXT NOT NULL,
    data         JSONB NOT NULL DEFAULT '{}',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX reports_kind ON reports (kind, id DESC);

CREATE TABLE staged_reports (
    token        TEXT PRIMARY KEY,
    reporter_id  BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    channel_id   BIGINT NOT NULL,
    message_id   BIGINT NOT NULL,
    snapshot     JSONB NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE report_email_codes (
    email        TEXT NOT NULL,
    menu         TEXT NOT NULL,
    code         TEXT NOT NULL,
    token        TEXT,
    attempts     INT NOT NULL DEFAULT 0,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (email, menu)
);

-- Discovery settings and the guild profile (tag, traits, visibility and the like).
CREATE TABLE guild_discovery (
    guild_id     BIGINT PRIMARY KEY REFERENCES guilds(id) ON DELETE CASCADE,
    metadata     JSONB NOT NULL DEFAULT '{}',
    profile      JSONB NOT NULL DEFAULT '{}'
);
