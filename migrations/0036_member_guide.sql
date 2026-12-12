-- Per-guild profile extras (pronouns, colors, effect), onboarding answers and
-- server guide progress for each member.
ALTER TABLE members
    ADD COLUMN profile JSONB NOT NULL DEFAULT '{}',
    ADD COLUMN onboarding JSONB,
    ADD COLUMN guide_progress JSONB NOT NULL DEFAULT '{}';
