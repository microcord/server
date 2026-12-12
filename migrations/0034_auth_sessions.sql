-- One row per user token seen, so people can list and log out their sessions.
CREATE TABLE auth_sessions (
    id_hash     TEXT PRIMARY KEY,
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    os          TEXT,
    platform    TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used   TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked     BOOLEAN NOT NULL DEFAULT false
);
CREATE INDEX auth_sessions_user ON auth_sessions (user_id, last_used DESC);
