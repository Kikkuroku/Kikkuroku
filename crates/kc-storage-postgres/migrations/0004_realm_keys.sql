CREATE TABLE realm_keys (
    tenant_id uuid NOT NULL CONSTRAINT realm_keys_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    id uuid NOT NULL,
    kid text NOT NULL,
    algorithm jsonb NOT NULL,
    status jsonb NOT NULL,
    priority integer NOT NULL,
    material jsonb NOT NULL,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT realm_keys_kid__kid UNIQUE (tenant_id, realm_id, kid),
    CONSTRAINT realm_keys_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE
);

ALTER TABLE realm_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE realm_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON realm_keys USING (tenant_id = kc_current_tenant());
