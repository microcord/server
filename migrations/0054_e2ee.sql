-- Post-quantum end-to-end encrypted group DMs (MLS), served under /microcord/e2ee/.
-- The server only relays and orders MLS messages; it never holds a key that can
-- read them. See docs/e2ee.md.

-- Set on a group DM that is end-to-end encrypted: the MLS ciphersuite it uses.
ALTER TABLE channels ADD COLUMN IF NOT EXISTS e2ee_ciphersuite INTEGER;

-- A user's long-term identity: one Ed25519 key and one ML-DSA-65 key. Both sign
-- every device certificate.
CREATE TABLE IF NOT EXISTS e2ee_identities (
    user_id     BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    ed25519_key BYTEA NOT NULL,
    mldsa65_key BYTEA NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One device (an app install) of a user, with its certificate.
CREATE TABLE IF NOT EXISTS e2ee_devices (
    id                BIGINT PRIMARY KEY,
    user_id           BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    signature_key     BYTEA NOT NULL,          -- the device's Ed25519 MLS signature key
    name              TEXT NOT NULL DEFAULT '',
    created_ms        BIGINT NOT NULL,         -- signed into the certificate
    ed25519_signature BYTEA NOT NULL,
    mldsa65_signature BYTEA NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS e2ee_devices_user ON e2ee_devices (user_id);
CREATE UNIQUE INDEX IF NOT EXISTS e2ee_devices_key ON e2ee_devices (signature_key);

-- MLS KeyPackages waiting to be claimed. A last-resort package is handed out
-- again and again once the others run out.
CREATE TABLE IF NOT EXISTS e2ee_key_packages (
    id          BIGSERIAL PRIMARY KEY,
    device_id   BIGINT NOT NULL REFERENCES e2ee_devices(id) ON DELETE CASCADE,
    ciphersuite INTEGER NOT NULL,
    data        BYTEA NOT NULL,
    last_resort BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS e2ee_key_packages_device ON e2ee_key_packages (device_id, ciphersuite, last_resort);

-- The server's view of each encrypted channel's MLS group: its epoch and which
-- device sits in each leaf (0 = blank), worked out from the commits it relays.
CREATE TABLE IF NOT EXISTS e2ee_groups (
    channel_id BIGINT PRIMARY KEY REFERENCES channels(id) ON DELETE CASCADE,
    epoch      BIGINT NOT NULL DEFAULT 0,
    leaves     BIGINT[] NOT NULL DEFAULT '{}',
    group_info BYTEA,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Commits (kind 1) and the server's own Remove proposals (kind 2), in order.
CREATE TABLE IF NOT EXISTS e2ee_handshakes (
    id            BIGINT PRIMARY KEY,
    channel_id    BIGINT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    epoch         BIGINT NOT NULL,             -- the epoch it was made in
    kind          SMALLINT NOT NULL,
    sender_device BIGINT,                      -- NULL for the server
    data          BYTEA NOT NULL,
    proposal_ref  BYTEA,                       -- server proposals: their MLS reference
    leaf          INTEGER,                     -- server proposals: the leaf they remove
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS e2ee_handshakes_channel ON e2ee_handshakes (channel_id, id);

-- Welcome messages waiting for the device they add.
CREATE TABLE IF NOT EXISTS e2ee_welcomes (
    id         BIGINT PRIMARY KEY,
    device_id  BIGINT NOT NULL REFERENCES e2ee_devices(id) ON DELETE CASCADE,
    channel_id BIGINT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    epoch      BIGINT NOT NULL,                -- the epoch the welcome joins at
    data       BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS e2ee_welcomes_device ON e2ee_welcomes (device_id, id);
