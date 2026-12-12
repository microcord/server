CREATE TABLE stickers (
    id          BIGINT PRIMARY KEY,
    guild_id    BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    description TEXT,
    tags        TEXT NOT NULL DEFAULT '',
    -- 1 PNG, 2 APNG, 3 Lottie, 4 GIF
    format_type SMALLINT NOT NULL,
    user_id     BIGINT REFERENCES users(id) ON DELETE SET NULL,
    available   BOOLEAN NOT NULL DEFAULT true
);
CREATE INDEX stickers_guild ON stickers (guild_id);

ALTER TABLE messages ADD COLUMN sticker_items JSONB NOT NULL DEFAULT '[]'::jsonb;
