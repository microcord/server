-- Threads are channels (types 10, 11, 12) whose parent_id is the text, announcement
-- or forum channel they live in. Forum settings live on the forum channel.
ALTER TABLE channels
    ADD COLUMN archived BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN archive_timestamp TIMESTAMPTZ,
    ADD COLUMN auto_archive_duration INTEGER,
    ADD COLUMN locked BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN invitable BOOLEAN,
    ADD COLUMN message_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN total_message_sent INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN member_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN applied_tags BIGINT[] NOT NULL DEFAULT '{}',
    ADD COLUMN available_tags JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN default_auto_archive_duration INTEGER,
    ADD COLUMN default_thread_rate_limit_per_user INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN default_reaction_emoji JSONB,
    ADD COLUMN default_sort_order SMALLINT,
    ADD COLUMN default_forum_layout SMALLINT NOT NULL DEFAULT 0;
CREATE INDEX channels_threads ON channels (parent_id, archived) WHERE type IN (10, 11, 12);

CREATE TABLE thread_members (
    thread_id       BIGINT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    user_id         BIGINT NOT NULL,
    join_timestamp  TIMESTAMPTZ NOT NULL DEFAULT now(),
    flags           INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (thread_id, user_id)
);
CREATE INDEX thread_members_user ON thread_members (user_id);
