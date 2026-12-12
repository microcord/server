-- Text message codes for phone verification and SMS two-factor.
CREATE TABLE IF NOT EXISTS sms_codes (
    id          BIGSERIAL PRIMARY KEY,
    phone       TEXT NOT NULL,
    purpose     TEXT NOT NULL,
    user_id     BIGINT,
    code_hash   TEXT NOT NULL,
    token_hash  TEXT,
    attempts    INT NOT NULL DEFAULT 0,
    used        BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at  TIMESTAMPTZ NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS sms_codes_phone ON sms_codes (phone, created_at);
CREATE INDEX IF NOT EXISTS sms_codes_token ON sms_codes (token_hash) WHERE token_hash IS NOT NULL;

ALTER TABLE users ADD COLUMN IF NOT EXISTS sms_mfa BOOLEAN NOT NULL DEFAULT FALSE;
