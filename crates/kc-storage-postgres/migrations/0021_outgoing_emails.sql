-- The e-mail outbox: messages rendered with the work that asked for them, sent by a job.
CREATE TABLE outgoing_emails (
    tenant_id uuid NOT NULL CONSTRAINT outgoing_emails_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    id uuid NOT NULL,
    recipient text NOT NULL,
    subject text NOT NULL,
    text_body text NOT NULL,
    html_body text NOT NULL,
    attempts bigint NOT NULL,
    next_attempt_at timestamptz NOT NULL,
    last_error text,
    created_at timestamptz NOT NULL,
    version bigint NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT outgoing_emails_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX outgoing_emails_due ON outgoing_emails (tenant_id, next_attempt_at, id);

ALTER TABLE outgoing_emails ENABLE ROW LEVEL SECURITY;
ALTER TABLE outgoing_emails FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON outgoing_emails USING (tenant_id = kc_current_tenant());
