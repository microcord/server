-- When each voice channel's current session began (someone joined an empty channel).
ALTER TABLE channels ADD COLUMN voice_started_at TIMESTAMPTZ;
UPDATE channels c SET voice_started_at = (SELECT min(joined_at) FROM voice_states v WHERE v.channel_id = c.id);
