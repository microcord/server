-- Private notes a user keeps about other users.
CREATE TABLE user_notes (
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target_id   BIGINT NOT NULL,
    note        TEXT NOT NULL,
    PRIMARY KEY (user_id, target_id)
);
