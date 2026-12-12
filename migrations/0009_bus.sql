-- Events too large for a NOTIFY payload, for the postgres event bus. Rows are
-- read right away by every node and swept after a few minutes.
CREATE TABLE bus_events (
    id          BIGSERIAL PRIMARY KEY,
    payload     JSONB NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX bus_events_created ON bus_events (created_at);
