-- Two-factor login (TOTP, WebAuthn, backup codes) and self-service account disable/delete.
ALTER TABLE users
    ADD COLUMN totp_secret TEXT,
    ADD COLUMN totp_last_step BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN authenticator_types SMALLINT[] NOT NULL DEFAULT '{}',
    ADD COLUMN deletion_scheduled_at TIMESTAMPTZ,
    -- Disabled by the user themselves, so logging in with `undelete` restores it.
    ADD COLUMN self_disabled BOOLEAN NOT NULL DEFAULT false;

CREATE TABLE mfa_backup_codes (
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code TEXT NOT NULL,
    consumed BOOLEAN NOT NULL DEFAULT false,
    PRIMARY KEY (user_id, code)
);

CREATE TABLE webauthn_credentials (
    id BIGINT PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    cred_id TEXT NOT NULL UNIQUE,
    public_key BYTEA NOT NULL,
    sign_count BIGINT NOT NULL DEFAULT 0,
    last_used TIMESTAMPTZ
);
CREATE INDEX webauthn_credentials_user ON webauthn_credentials (user_id);

-- Tickets are signed and stateless; this table only counts attempts and marks single use.
CREATE TABLE mfa_ticket_uses (
    hash TEXT PRIMARY KEY,
    attempts INT NOT NULL DEFAULT 0,
    consumed BOOLEAN NOT NULL DEFAULT false,
    expires_at TIMESTAMPTZ NOT NULL
);
