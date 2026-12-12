-- Member verification gate: one join request per user per guild.
CREATE TABLE guild_join_requests (
    id BIGINT PRIMARY KEY,
    guild_id BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'STARTED',
    form_responses JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    reviewed_at TIMESTAMPTZ,
    actioned_by BIGINT,
    rejection_reason TEXT,
    last_seen TIMESTAMPTZ,
    interview_channel_id BIGINT,
    UNIQUE (guild_id, user_id)
);
CREATE INDEX guild_join_requests_status ON guild_join_requests (guild_id, status, id);
