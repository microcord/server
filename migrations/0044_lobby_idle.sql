-- When a lobby last became empty; it shuts down idle_timeout_seconds after that.
ALTER TABLE lobbies ADD COLUMN empty_since TIMESTAMPTZ;
UPDATE lobbies l SET empty_since = now() WHERE NOT EXISTS (SELECT 1 FROM lobby_members m WHERE m.lobby_id = l.id);
CREATE INDEX lobbies_empty_since ON lobbies (empty_since) WHERE empty_since IS NOT NULL;
