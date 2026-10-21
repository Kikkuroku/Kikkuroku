CREATE TABLE organization_invitations (
    tenant_id uuid NOT NULL CONSTRAINT organization_invitations_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    email text NOT NULL,
    first_name text,
    last_name text,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT organization_invitations_email__email UNIQUE (tenant_id, realm_id, organization_id, email),
    CONSTRAINT organization_invitations_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT organization_invitations_organization__organization
        FOREIGN KEY (tenant_id, realm_id, organization_id)
        REFERENCES organizations (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE TABLE client_initial_access (
    tenant_id uuid NOT NULL CONSTRAINT client_initial_access_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    id uuid NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz,
    count bigint NOT NULL,
    remaining bigint NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT client_initial_access_count__count_must_be_positive CHECK (count > 0),
    CONSTRAINT client_initial_access_remaining__remaining_must_not_be_negative CHECK (remaining >= 0),
    CONSTRAINT client_initial_access_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE revoked_tokens (
    tenant_id uuid NOT NULL CONSTRAINT revoked_tokens_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    token_id text NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, token_id),
    CONSTRAINT revoked_tokens_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX revoked_tokens_expiry ON revoked_tokens (tenant_id, expires_at);

CREATE TABLE localized_texts (
    tenant_id uuid NOT NULL CONSTRAINT localized_texts_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    locale text NOT NULL,
    texts jsonb NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, locale),
    CONSTRAINT localized_texts_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE
);

DO $$
DECLARE
    tenant_table text;
BEGIN
    FOREACH tenant_table IN ARRAY ARRAY[
        'organization_invitations', 'client_initial_access', 'revoked_tokens', 'localized_texts'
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
