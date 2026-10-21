-- Every row is visible only to transactions bound to its tenant (`kc.tenant_id`); tenant
-- management transactions set `kc.system`. FORCE applies the policies to the table owner too.

CREATE FUNCTION kc_current_tenant() RETURNS uuid
    LANGUAGE sql STABLE
    AS $$ SELECT NULLIF(current_setting('kc.tenant_id', true), '')::uuid $$;

ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenants
    USING (id = kc_current_tenant() OR current_setting('kc.system', true) = 'on')
    WITH CHECK (current_setting('kc.system', true) = 'on');

DO $$
DECLARE
    tenant_table text;
BEGIN
    FOREACH tenant_table IN ARRAY ARRAY[
        'realms', 'authentication_flows', 'components', 'clients', 'client_scopes', 'roles',
        'role_composites', 'client_scope_bindings', 'client_role_scope_mappings',
        'scope_role_mappings', 'identity_providers', 'identity_provider_mappers', 'organizations',
        'organization_domains', 'organization_identity_providers', 'groups', 'group_role_mappings',
        'users', 'user_role_mappings', 'user_group_memberships', 'organization_members',
        'credentials', 'federated_identities', 'user_consents', 'user_consent_scopes',
        'required_actions', 'realm_default_groups', 'realm_default_client_scopes'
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
