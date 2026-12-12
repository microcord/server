-- Friend invites: links that make the person who opens them a friend of the inviter.
CREATE TABLE friend_invites (
    code        TEXT PRIMARY KEY,
    inviter_id  BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    max_age     INTEGER NOT NULL DEFAULT 604800,
    max_uses    INTEGER NOT NULL DEFAULT 5,
    uses        INTEGER NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ
);
CREATE INDEX friend_invites_inviter ON friend_invites (inviter_id);

-- Persistent DAVE public keys users upload for voice identity verification.
CREATE TABLE voice_public_keys (
    user_id      BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    key_version  SMALLINT NOT NULL,
    public_key   BYTEA NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, public_key)
);
