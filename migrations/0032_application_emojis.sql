-- Emojis that belong to an application rather than a guild. The image is kept
-- under emojis/{id} like a guild emoji, so the CDN serves both the same way.
CREATE TABLE application_emojis (
    id             BIGINT PRIMARY KEY,
    application_id BIGINT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    user_id        BIGINT REFERENCES users(id) ON DELETE SET NULL,
    animated       BOOLEAN NOT NULL DEFAULT false,
    UNIQUE (application_id, name)
);
