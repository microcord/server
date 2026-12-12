-- One-time handoff tokens that pass a signed-in state to another client.
CREATE TABLE auth_handoffs (
    token_hash  TEXT PRIMARY KEY,
    key         TEXT NOT NULL,
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ip          TEXT NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL
);
