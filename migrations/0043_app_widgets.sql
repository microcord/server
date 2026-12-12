-- Application widget configs, users' application identities and profile game widgets.

CREATE TABLE app_widget_configs (
    id              BIGINT PRIMARY KEY,
    application_id  BIGINT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    display_name    TEXT NOT NULL,
    surfaces        JSONB NOT NULL DEFAULT '{}',
    status          TEXT NOT NULL DEFAULT 'draft',
    published_at    TIMESTAMPTZ,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX app_widget_configs_app ON app_widget_configs (application_id);

CREATE TABLE app_identities (
    application_id      BIGINT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    user_id             BIGINT NOT NULL,
    external_user_id    TEXT NOT NULL,
    username            TEXT,
    metadata            JSONB,
    data                JSONB,
    data_trusted        BOOLEAN NOT NULL DEFAULT FALSE,
    connection_visible  BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (application_id, user_id, external_user_id)
);
CREATE INDEX app_identities_user ON app_identities (user_id);

CREATE TABLE user_profile_widgets (
    user_id     BIGINT PRIMARY KEY,
    widgets     JSONB NOT NULL DEFAULT '[]'
);
