-- Invites only some users may see and accept, and roles an invite gives on joining.
ALTER TABLE invites ADD COLUMN targeted BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE invites ADD COLUMN role_ids BIGINT[] NOT NULL DEFAULT '{}';
ALTER TABLE invites ADD COLUMN targets_updated_at TIMESTAMPTZ;
CREATE TABLE invite_target_users (
    code     TEXT NOT NULL REFERENCES invites(code) ON DELETE CASCADE,
    user_id  BIGINT NOT NULL,
    PRIMARY KEY (code, user_id)
);
