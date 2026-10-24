-- A tenant's own host names, each belonging to one tenant. `role` is "canonical" (the host of
-- the tenant's issuers, at most one per tenant), or "serve" or "redirect" for aliases.
CREATE TABLE tenant_domains (
    domain text NOT NULL CONSTRAINT tenant_domains_domain__domain PRIMARY KEY,
    tenant_id uuid NOT NULL CONSTRAINT tenant_domains_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    role jsonb NOT NULL
);

CREATE UNIQUE INDEX tenant_domains_canonical__canonical_domain
    ON tenant_domains (tenant_id) WHERE role = '"canonical"';
CREATE INDEX tenant_domains_tenant ON tenant_domains (tenant_id);

ALTER TABLE tenant_domains ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_domains FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenant_domains
    USING (tenant_id = kc_current_tenant() OR current_setting('kc.system', true) = 'on')
    WITH CHECK (current_setting('kc.system', true) = 'on');
