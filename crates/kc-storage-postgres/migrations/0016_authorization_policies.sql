-- Authorization policies and fine-grained admin permissions of a realm. Their content is JSON;
-- the policies an aggregate combines and the policies of a permission are also kept as
-- relations, so a policy still named cannot be deleted.
CREATE TABLE policies (
    tenant_id uuid NOT NULL CONSTRAINT policies_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    id uuid NOT NULL,
    name text NOT NULL,
    data jsonb NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT policies_name__name UNIQUE (tenant_id, realm_id, name),
    CONSTRAINT policies_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE policy_members (
    tenant_id uuid NOT NULL CONSTRAINT policy_members_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    aggregate_id uuid NOT NULL,
    member_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, aggregate_id, member_id),
    CONSTRAINT policy_members_aggregate__policy FOREIGN KEY (tenant_id, realm_id, aggregate_id)
        REFERENCES policies (tenant_id, realm_id, id) ON DELETE CASCADE,
    CONSTRAINT policy_members_member__policy FOREIGN KEY (tenant_id, realm_id, member_id)
        REFERENCES policies (tenant_id, realm_id, id)
);

CREATE INDEX policy_members_member ON policy_members (tenant_id, realm_id, member_id);

CREATE TABLE admin_permissions (
    tenant_id uuid NOT NULL CONSTRAINT admin_permissions_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    id uuid NOT NULL,
    name text NOT NULL,
    data jsonb NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT admin_permissions_name__name UNIQUE (tenant_id, realm_id, name),
    CONSTRAINT admin_permissions_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE admin_permission_policies (
    tenant_id uuid NOT NULL CONSTRAINT admin_permission_policies_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    permission_id uuid NOT NULL,
    policy_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, permission_id, policy_id),
    CONSTRAINT admin_permission_policies_permission__admin_permission
        FOREIGN KEY (tenant_id, realm_id, permission_id)
        REFERENCES admin_permissions (tenant_id, realm_id, id) ON DELETE CASCADE,
    CONSTRAINT admin_permission_policies_policy__policy FOREIGN KEY (tenant_id, realm_id, policy_id)
        REFERENCES policies (tenant_id, realm_id, id)
);

CREATE INDEX admin_permission_policies_policy
    ON admin_permission_policies (tenant_id, realm_id, policy_id);

DO $$
DECLARE
    tenant_table text;
BEGIN
    FOREACH tenant_table IN ARRAY ARRAY[
        'policies', 'policy_members', 'admin_permissions', 'admin_permission_policies'
    ] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tenant_table);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tenant_table);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I USING (tenant_id = kc_current_tenant())',
            tenant_table
        );
    END LOOP;
END
$$;
