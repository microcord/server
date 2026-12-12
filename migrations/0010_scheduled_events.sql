CREATE TABLE guild_scheduled_events (
    id                      BIGINT PRIMARY KEY,
    guild_id                BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    channel_id              BIGINT REFERENCES channels(id) ON DELETE SET NULL,
    creator_id              BIGINT,
    name                    TEXT NOT NULL,
    description             TEXT,
    scheduled_start_time    TIMESTAMPTZ NOT NULL,
    scheduled_end_time      TIMESTAMPTZ,
    privacy_level           SMALLINT NOT NULL DEFAULT 2,
    status                  SMALLINT NOT NULL DEFAULT 1,
    entity_type             SMALLINT NOT NULL,
    location                TEXT,
    image                   TEXT
);
CREATE INDEX guild_scheduled_events_guild ON guild_scheduled_events (guild_id) WHERE status IN (1, 2);

CREATE TABLE guild_scheduled_event_users (
    event_id    BIGINT NOT NULL REFERENCES guild_scheduled_events(id) ON DELETE CASCADE,
    user_id     BIGINT NOT NULL,
    PRIMARY KEY (event_id, user_id)
);
CREATE INDEX guild_scheduled_event_users_user ON guild_scheduled_event_users (user_id);
