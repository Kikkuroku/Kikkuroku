-- WebAssembly components installed in realms: their modules, stored once per realm under their
-- hash, and the installations running them. A module stays while an installation of its realm
-- runs it; installation settings are JSON whose secrets are sealed.
CREATE TABLE extension_modules (
    tenant_id uuid NOT NULL CONSTRAINT extension_modules_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    hash text NOT NULL,
    bytes bytea NOT NULL,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, hash),
    CONSTRAINT extension_modules_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE extensions (
    tenant_id uuid NOT NULL CONSTRAINT extensions_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    id uuid NOT NULL,
    name text NOT NULL,
    module text NOT NULL,
    enabled boolean NOT NULL,
    settings jsonb NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT extensions_name__name UNIQUE (tenant_id, realm_id, name),
    CONSTRAINT extensions_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT extensions_module__extension_module FOREIGN KEY (tenant_id, realm_id, module)
        REFERENCES extension_modules (tenant_id, realm_id, hash)
);

CREATE INDEX extensions_module ON extensions (tenant_id, realm_id, module);

ALTER TABLE extension_modules ENABLE ROW LEVEL SECURITY;
ALTER TABLE extension_modules FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON extension_modules USING (tenant_id = kc_current_tenant());
ALTER TABLE extensions ENABLE ROW LEVEL SECURITY;
ALTER TABLE extensions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON extensions USING (tenant_id = kc_current_tenant());
