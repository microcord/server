CREATE TABLE audit_log_entries (
    id          BIGINT PRIMARY KEY,
    guild_id    BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    user_id     BIGINT,
    action_type SMALLINT NOT NULL,
    target_id   BIGINT,
    reason      TEXT,
    changes     JSONB NOT NULL DEFAULT '[]',
    options     JSONB
);
CREATE INDEX audit_log_guild ON audit_log_entries (guild_id, id DESC);
