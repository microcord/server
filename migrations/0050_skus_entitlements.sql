-- An app's SKUs, made by its developers, and entitlements to them. Nothing is
-- sold: entitlements come from the developer's test grants.
CREATE TABLE skus (
    id              BIGINT PRIMARY KEY,
    application_id  BIGINT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    type            SMALLINT NOT NULL,
    name            TEXT NOT NULL,
    flags           INTEGER NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX skus_app ON skus (application_id);

CREATE TABLE entitlements (
    id              BIGINT PRIMARY KEY,
    application_id  BIGINT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    sku_id          BIGINT NOT NULL REFERENCES skus(id) ON DELETE CASCADE,
    user_id         BIGINT,
    guild_id        BIGINT,
    type            SMALLINT NOT NULL,
    deleted         BOOLEAN NOT NULL DEFAULT FALSE,
    consumed        BOOLEAN NOT NULL DEFAULT FALSE,
    starts_at       TIMESTAMPTZ,
    ends_at         TIMESTAMPTZ
);
CREATE INDEX entitlements_app ON entitlements (application_id, id);
CREATE INDEX entitlements_user ON entitlements (user_id) WHERE user_id IS NOT NULL;
CREATE INDEX entitlements_guild ON entitlements (guild_id) WHERE guild_id IS NOT NULL;
