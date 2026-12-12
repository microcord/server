-- Polls attached to messages, and who voted for what.
CREATE TABLE IF NOT EXISTS polls (
    message_id        BIGINT PRIMARY KEY,
    channel_id        BIGINT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    author_id         BIGINT NOT NULL,
    question          JSONB NOT NULL,
    answers           JSONB NOT NULL,
    allow_multiselect BOOLEAN NOT NULL DEFAULT false,
    layout_type       INT NOT NULL DEFAULT 1,
    expiry            TIMESTAMPTZ,
    finalized         BOOLEAN NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS polls_open ON polls (expiry) WHERE NOT finalized;

CREATE TABLE IF NOT EXISTS poll_votes (
    message_id BIGINT NOT NULL REFERENCES polls(message_id) ON DELETE CASCADE,
    answer_id  INT NOT NULL,
    user_id    BIGINT NOT NULL,
    voted_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (message_id, user_id, answer_id)
);
CREATE INDEX IF NOT EXISTS poll_votes_answer ON poll_votes (message_id, answer_id, user_id);
