-- Who is in which voice channel. One row per user per guild.
CREATE TABLE voice_states (
    guild_id BIGINT NOT NULL,
    user_id BIGINT NOT NULL,
    channel_id BIGINT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    session_id TEXT NOT NULL,
    self_mute BOOLEAN NOT NULL DEFAULT FALSE,
    self_deaf BOOLEAN NOT NULL DEFAULT FALSE,
    self_video BOOLEAN NOT NULL DEFAULT FALSE,
    self_stream BOOLEAN NOT NULL DEFAULT FALSE,
    suppress BOOLEAN NOT NULL DEFAULT FALSE,
    request_to_speak_timestamp TIMESTAMPTZ,
    joined_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (guild_id, user_id),
    FOREIGN KEY (guild_id, user_id) REFERENCES members(guild_id, user_id) ON DELETE CASCADE
);
CREATE INDEX voice_states_channel ON voice_states (channel_id);
CREATE INDEX voice_states_session ON voice_states (session_id);
