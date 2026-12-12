-- Message search: a word index on content ('simple' keeps every language's words
-- as written, lowercased), and a per-guild index for guild-wide searches.
ALTER TABLE messages ADD COLUMN search tsvector GENERATED ALWAYS AS (to_tsvector('simple', content)) STORED;
CREATE INDEX messages_search ON messages USING GIN (search);
CREATE INDEX messages_guild_id ON messages (guild_id, id DESC) WHERE guild_id IS NOT NULL;
