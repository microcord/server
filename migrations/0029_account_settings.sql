-- Saved copies of a user's per-guild notification settings.
CREATE TABLE notification_snapshots (
    id          BIGINT PRIMARY KEY,
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    label       TEXT,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    data        JSONB NOT NULL
);
CREATE INDEX notification_snapshots_user ON notification_snapshots (user_id, id);

-- Custom video call backgrounds.
CREATE TABLE video_filter_assets (
    id        BIGINT PRIMARY KEY,
    user_id   BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    type      INT NOT NULL DEFAULT 0,
    asset     TEXT NOT NULL,
    last_used TIMESTAMPTZ
);
CREATE INDEX video_filter_assets_user ON video_filter_assets (user_id, id);
