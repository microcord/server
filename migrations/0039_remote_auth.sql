-- QR code login: a desktop's key, then the phone's user, handshake and ticket.
CREATE TABLE remote_auth_sessions (
    fingerprint      TEXT PRIMARY KEY,
    public_key       BYTEA NOT NULL,
    user_id          BIGINT REFERENCES users(id) ON DELETE CASCADE,
    handshake_hash   TEXT UNIQUE,
    ticket_hash      TEXT UNIQUE,
    expires_at       TIMESTAMPTZ NOT NULL
);
