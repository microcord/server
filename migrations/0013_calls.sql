-- Calls in DMs and group DMs.
CREATE TABLE calls (
    channel_id BIGINT PRIMARY KEY REFERENCES channels(id) ON DELETE CASCADE,
    message_id BIGINT NOT NULL,
    region TEXT NOT NULL DEFAULT 'local',
    ringing BIGINT[] NOT NULL DEFAULT '{}',
    started_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- What a call message (type 3) shows: who took part and when it ended.
CREATE TABLE call_messages (
    message_id BIGINT PRIMARY KEY,
    channel_id BIGINT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    participants BIGINT[] NOT NULL DEFAULT '{}',
    ended_at TIMESTAMPTZ
);

-- Who is in which call. A user is in at most one call at a time.
CREATE TABLE private_voice_states (
    user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    channel_id BIGINT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    session_id TEXT NOT NULL,
    self_mute BOOLEAN NOT NULL DEFAULT FALSE,
    self_deaf BOOLEAN NOT NULL DEFAULT FALSE,
    self_video BOOLEAN NOT NULL DEFAULT FALSE,
    self_stream BOOLEAN NOT NULL DEFAULT FALSE,
    joined_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX private_voice_states_channel ON private_voice_states (channel_id);
CREATE INDEX private_voice_states_session ON private_voice_states (session_id);
