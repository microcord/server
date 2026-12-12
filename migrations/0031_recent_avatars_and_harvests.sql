-- Avatars a user had before, so the picker can offer them again.
CREATE TABLE recent_avatars (
    id          BIGINT PRIMARY KEY,
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    hash        TEXT NOT NULL,
    description TEXT,
    UNIQUE (user_id, hash)
);

-- Requests for a copy of a user's data.
CREATE TABLE harvests (
    id           BIGINT PRIMARY KEY,
    user_id      BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    email        TEXT,
    token        TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ
);
CREATE INDEX harvests_user ON harvests (user_id, id DESC);
