-- Go Live streams. A stream has its own voice room (rtc_server_id) on a voice
-- server, which the owner sends to and viewers receive from.
CREATE TABLE streams (
    stream_key      TEXT PRIMARY KEY,
    owner_id        BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    guild_id        BIGINT,
    channel_id      BIGINT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    rtc_server_id   BIGINT NOT NULL,
    rtc_channel_id  BIGINT NOT NULL,
    region          TEXT NOT NULL DEFAULT 'local',
    paused          BOOLEAN NOT NULL DEFAULT false,
    viewer_ids      BIGINT[] NOT NULL DEFAULT '{}',
    preview         TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX streams_owner ON streams (owner_id);
CREATE INDEX streams_channel ON streams (channel_id);
CREATE INDEX streams_viewers ON streams USING gin (viewer_ids);
