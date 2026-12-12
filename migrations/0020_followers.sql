-- Channel follower webhooks (type 2) remember the announcement channel they follow.
ALTER TABLE webhooks
    ADD COLUMN source_guild_id BIGINT,
    ADD COLUMN source_channel_id BIGINT REFERENCES channels(id) ON DELETE CASCADE;
CREATE INDEX webhooks_source_channel ON webhooks (source_channel_id) WHERE source_channel_id IS NOT NULL;
