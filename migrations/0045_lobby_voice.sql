-- Lobby voice calls: which members are connected, from which gateway session.
CREATE TABLE lobby_voice_states (
    lobby_id   BIGINT NOT NULL,
    user_id    BIGINT NOT NULL,
    session_id TEXT NOT NULL,
    self_mute  BOOLEAN NOT NULL DEFAULT false,
    self_deaf  BOOLEAN NOT NULL DEFAULT false,
    self_video BOOLEAN NOT NULL DEFAULT false,
    joined_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (lobby_id, user_id),
    FOREIGN KEY (lobby_id, user_id) REFERENCES lobby_members (lobby_id, user_id) ON DELETE CASCADE
);
CREATE INDEX lobby_voice_states_session ON lobby_voice_states (session_id);
CREATE INDEX lobby_voice_states_user ON lobby_voice_states (user_id);
