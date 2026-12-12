-- Recurring scheduled events: the rule, per-occurrence exceptions and
-- per-occurrence responses.
ALTER TABLE guild_scheduled_events ADD COLUMN recurrence_rule JSONB;

CREATE TABLE guild_scheduled_event_exceptions (
    event_id                BIGINT NOT NULL REFERENCES guild_scheduled_events(id) ON DELETE CASCADE,
    exception_id            BIGINT NOT NULL,
    is_canceled             BOOLEAN NOT NULL DEFAULT false,
    scheduled_start_time    TIMESTAMPTZ,
    scheduled_end_time      TIMESTAMPTZ,
    PRIMARY KEY (event_id, exception_id)
);

CREATE TABLE guild_scheduled_event_exception_users (
    event_id        BIGINT NOT NULL REFERENCES guild_scheduled_events(id) ON DELETE CASCADE,
    exception_id    BIGINT NOT NULL,
    user_id         BIGINT NOT NULL,
    response        SMALLINT NOT NULL,
    PRIMARY KEY (event_id, exception_id, user_id)
);
CREATE INDEX guild_scheduled_event_exception_users_user ON guild_scheduled_event_exception_users (user_id);
