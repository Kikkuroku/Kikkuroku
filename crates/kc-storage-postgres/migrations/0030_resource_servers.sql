-- Clients acting as resource servers: the scopes of access to their resources, the resources,
-- the policies they own and their permissions. Every row names its server, so foreign keys keep
-- references within one server; deleting the client deletes all of it. The relations between
-- policies and permissions also refer to the client directly, so its deletion removes them
-- before the checks of the policies they name run.
CREATE TABLE resource_scopes (
    tenant_id uuid NOT NULL CONSTRAINT resource_scopes_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    server_id uuid NOT NULL,
    id uuid NOT NULL,
    name text NOT NULL,
    data jsonb NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT resource_scopes_server_id__id UNIQUE (tenant_id, realm_id, server_id, id),
    CONSTRAINT resource_scopes_name__name UNIQUE (tenant_id, realm_id, server_id, name),
    CONSTRAINT resource_scopes_server__client FOREIGN KEY (tenant_id, realm_id, server_id)
        REFERENCES clients (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE TABLE resources (
    tenant_id uuid NOT NULL CONSTRAINT resources_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    server_id uuid NOT NULL,
    id uuid NOT NULL,
    name text NOT NULL,
    data jsonb NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT resources_server_id__id UNIQUE (tenant_id, realm_id, server_id, id),
    CONSTRAINT resources_name__name UNIQUE (tenant_id, realm_id, server_id, name),
    CONSTRAINT resources_server__client FOREIGN KEY (tenant_id, realm_id, server_id)
        REFERENCES clients (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE TABLE resource_scope_bindings (
    tenant_id uuid NOT NULL CONSTRAINT resource_scope_bindings_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    server_id uuid NOT NULL,
    resource_id uuid NOT NULL,
    scope_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, resource_id, scope_id),
    CONSTRAINT resource_scope_bindings_resource__resource
        FOREIGN KEY (tenant_id, realm_id, server_id, resource_id)
        REFERENCES resources (tenant_id, realm_id, server_id, id) ON DELETE CASCADE,
    CONSTRAINT resource_scope_bindings_scope__resource_scope
        FOREIGN KEY (tenant_id, realm_id, server_id, scope_id)
        REFERENCES resource_scopes (tenant_id, realm_id, server_id, id) ON DELETE CASCADE
);

CREATE INDEX resource_scope_bindings_scope
    ON resource_scope_bindings (tenant_id, realm_id, scope_id);

CREATE TABLE server_policies (
    tenant_id uuid NOT NULL CONSTRAINT server_policies_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    server_id uuid NOT NULL,
    id uuid NOT NULL,
    name text NOT NULL,
    data jsonb NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT server_policies_server_id__id UNIQUE (tenant_id, realm_id, server_id, id),
    CONSTRAINT server_policies_name__name UNIQUE (tenant_id, realm_id, server_id, name),
    CONSTRAINT server_policies_server__client FOREIGN KEY (tenant_id, realm_id, server_id)
        REFERENCES clients (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE TABLE server_policy_members (
    tenant_id uuid NOT NULL CONSTRAINT server_policy_members_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    server_id uuid NOT NULL,
    aggregate_id uuid NOT NULL,
    member_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, aggregate_id, member_id),
    CONSTRAINT server_policy_members_server__client FOREIGN KEY (tenant_id, realm_id, server_id)
        REFERENCES clients (tenant_id, realm_id, id) ON DELETE CASCADE,
    CONSTRAINT server_policy_members_aggregate__policy
        FOREIGN KEY (tenant_id, realm_id, server_id, aggregate_id)
        REFERENCES server_policies (tenant_id, realm_id, server_id, id) ON DELETE CASCADE,
    CONSTRAINT server_policy_members_member__policy
        FOREIGN KEY (tenant_id, realm_id, server_id, member_id)
        REFERENCES server_policies (tenant_id, realm_id, server_id, id)
);

CREATE INDEX server_policy_members_member
    ON server_policy_members (tenant_id, realm_id, member_id);

CREATE TABLE resource_permissions (
    tenant_id uuid NOT NULL CONSTRAINT resource_permissions_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    server_id uuid NOT NULL,
    id uuid NOT NULL,
    name text NOT NULL,
    data jsonb NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT resource_permissions_server_id__id UNIQUE (tenant_id, realm_id, server_id, id),
    CONSTRAINT resource_permissions_name__name UNIQUE (tenant_id, realm_id, server_id, name),
    CONSTRAINT resource_permissions_server__client FOREIGN KEY (tenant_id, realm_id, server_id)
        REFERENCES clients (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE TABLE resource_permission_policies (
    tenant_id uuid NOT NULL CONSTRAINT resource_permission_policies_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    server_id uuid NOT NULL,
    permission_id uuid NOT NULL,
    policy_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, permission_id, policy_id),
    CONSTRAINT resource_permission_policies_server__client
        FOREIGN KEY (tenant_id, realm_id, server_id)
        REFERENCES clients (tenant_id, realm_id, id) ON DELETE CASCADE,
    CONSTRAINT resource_permission_policies_permission__resource_permission
        FOREIGN KEY (tenant_id, realm_id, server_id, permission_id)
        REFERENCES resource_permissions (tenant_id, realm_id, server_id, id) ON DELETE CASCADE,
    CONSTRAINT resource_permission_policies_policy__policy
        FOREIGN KEY (tenant_id, realm_id, server_id, policy_id)
        REFERENCES server_policies (tenant_id, realm_id, server_id, id)
);

CREATE INDEX resource_permission_policies_policy
    ON resource_permission_policies (tenant_id, realm_id, policy_id);

DO $$
DECLARE
    tenant_table text;
BEGIN
    FOREACH tenant_table IN ARRAY ARRAY[
        'resource_scopes', 'resources', 'resource_scope_bindings', 'server_policies',
        'server_policy_members', 'resource_permissions', 'resource_permission_policies'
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
