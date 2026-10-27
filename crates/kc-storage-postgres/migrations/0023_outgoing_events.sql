-- The event outbox: one entry per event and sink, queued with the work that recorded the
-- event and delivered by a job.
CREATE TABLE outgoing_events (
    tenant_id uuid NOT NULL CONSTRAINT outgoing_events_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    id uuid NOT NULL,
    sink text NOT NULL,
    event jsonb NOT NULL,
    attempts bigint NOT NULL,
    next_attempt_at timestamptz NOT NULL,
    last_error text,
    created_at timestamptz NOT NULL,
    version bigint NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT outgoing_events_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX outgoing_events_due ON outgoing_events (tenant_id, next_attempt_at, id);
CREATE INDEX outgoing_events_age ON outgoing_events (tenant_id, created_at);

ALTER TABLE outgoing_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE outgoing_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON outgoing_events USING (tenant_id = kc_current_tenant());
