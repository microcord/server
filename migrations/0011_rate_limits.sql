-- Shared rate limit buckets for rate_limits.store = "postgres". Unlogged: losing them on a crash is fine.
CREATE UNLOGGED TABLE rate_buckets (
    k TEXT PRIMARY KEY,
    reset_at BIGINT NOT NULL,
    n INT NOT NULL
);
CREATE INDEX rate_buckets_reset ON rate_buckets (reset_at);
