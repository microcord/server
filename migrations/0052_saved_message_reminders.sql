-- A saved message with a due time is a reminder; without one it is a bookmark.
ALTER TABLE saved_messages ADD COLUMN IF NOT EXISTS due_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS saved_messages_user_saved_at ON saved_messages (user_id, saved_at DESC);
