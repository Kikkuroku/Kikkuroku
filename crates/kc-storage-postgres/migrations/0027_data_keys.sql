-- The data keys sealing each tenant's secrets at rest, each wrapped by the key encryption key
-- `kek_id` names, which is kept outside the database. Deleting a tenant deletes its data keys,
-- and with them the means to open the secrets sealed with them.
CREATE TABLE data_keys (
    tenant_id uuid NOT NULL CONSTRAINT data_keys_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    version integer NOT NULL CONSTRAINT data_keys_version__positive CHECK (version > 0),
    kek_id text NOT NULL,
    wrapped bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, version)
);

ALTER TABLE data_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE data_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON data_keys USING (tenant_id = kc_current_tenant());
