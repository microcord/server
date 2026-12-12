-- Read states for things other than channels: scheduled events, the guild home,
-- onboarding questions (per guild) and the notification center and message
-- requests (per user). read_state_type follows Discord's numbering (1-5).
CREATE TABLE feature_read_states (
    user_id          BIGINT   NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    read_state_type  SMALLINT NOT NULL,
    resource_id      BIGINT   NOT NULL,
    last_acked_id    BIGINT   NOT NULL DEFAULT 0,
    badge_count      INTEGER  NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, read_state_type, resource_id)
);
