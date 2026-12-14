-- The admin panel (/admin): admin accounts, panel logins, its audit log, and
-- instance settings an admin can change while the server runs.
ALTER TABLE users ADD COLUMN IF NOT EXISTS admin BOOLEAN NOT NULL DEFAULT FALSE;
-- Set when an admin bans the account (it is also disabled then).
ALTER TABLE users ADD COLUMN IF NOT EXISTS ban_reason TEXT;

CREATE TABLE IF NOT EXISTS admin_sessions (
    id_hash     TEXT PRIMARY KEY,           -- SHA-256 of the cookie value
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf        TEXT NOT NULL,
    ip          TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS admin_sessions_user ON admin_sessions (user_id);

CREATE TABLE IF NOT EXISTS admin_audit_log (
    id          BIGSERIAL PRIMARY KEY,
    at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    admin_id    BIGINT,                     -- NULL for the command line
    action      TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT '',
    target_id   BIGINT,
    detail      JSONB NOT NULL DEFAULT '{}'::jsonb,
    ip          TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS admin_audit_log_at ON admin_audit_log (at DESC);

-- Settings changed at runtime (the table is from 0001). A row here wins over the
-- config file until it is cleared.
ALTER TABLE instance_settings ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE instance_settings ADD COLUMN IF NOT EXISTS updated_by BIGINT;
