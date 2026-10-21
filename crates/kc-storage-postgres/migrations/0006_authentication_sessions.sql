CREATE TABLE authentication_sessions (
    tenant_id uuid NOT NULL CONSTRAINT authentication_sessions_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    id uuid NOT NULL,
    browser text NOT NULL,
    client_id uuid NOT NULL,
    user_id uuid,
    state jsonb NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    version bigint NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT authentication_sessions_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT authentication_sessions_client__client FOREIGN KEY (tenant_id, realm_id, client_id)
        REFERENCES clients (tenant_id, realm_id, id) ON DELETE CASCADE,
    CONSTRAINT authentication_sessions_user__user FOREIGN KEY (tenant_id, realm_id, user_id)
        REFERENCES users (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE INDEX authentication_sessions_expiry ON authentication_sessions (tenant_id, expires_at);

ALTER TABLE authentication_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE authentication_sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON authentication_sessions USING (tenant_id = kc_current_tenant());
