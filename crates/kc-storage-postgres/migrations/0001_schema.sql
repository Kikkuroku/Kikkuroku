-- Constraint names end in `__<label>`: the referenced entity for foreign keys, the field for
-- unique keys and the rule for checks. The storage layer maps errors by that label.

CREATE TABLE tenants (
    id uuid PRIMARY KEY,
    name text NOT NULL CONSTRAINT tenants_name__name UNIQUE,
    display_name text,
    enabled boolean NOT NULL,
    created_at timestamptz NOT NULL
);

CREATE TABLE realms (
    tenant_id uuid NOT NULL CONSTRAINT realms_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    id uuid NOT NULL,
    name text NOT NULL,
    display_name text,
    enabled boolean NOT NULL,
    organizations_enabled boolean NOT NULL,
    settings jsonb NOT NULL,
    default_role_id uuid,
    browser_flow uuid,
    registration_flow uuid,
    reset_credentials_flow uuid,
    client_authentication_flow uuid,
    first_broker_login_flow uuid,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT realms_name__name UNIQUE (tenant_id, name)
);

CREATE TABLE authentication_flows (
    tenant_id uuid NOT NULL CONSTRAINT authentication_flows_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    id uuid NOT NULL,
    alias text NOT NULL,
    settings jsonb NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT authentication_flows_alias__alias UNIQUE (tenant_id, realm_id, alias),
    CONSTRAINT authentication_flows_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE components (
    tenant_id uuid NOT NULL CONSTRAINT components_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    id uuid NOT NULL,
    parent_id uuid,
    name text NOT NULL,
    provider_type text NOT NULL,
    provider text NOT NULL,
    config jsonb NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT components_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT components_parent__component FOREIGN KEY (tenant_id, realm_id, parent_id)
        REFERENCES components (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE TABLE clients (
    tenant_id uuid NOT NULL CONSTRAINT clients_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    id uuid NOT NULL,
    client_id text NOT NULL,
    settings jsonb NOT NULL,
    browser_flow uuid,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT clients_client_id__client_id UNIQUE (tenant_id, realm_id, client_id),
    CONSTRAINT clients_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT clients_browser_flow__authentication_flow FOREIGN KEY (tenant_id, realm_id, browser_flow)
        REFERENCES authentication_flows (tenant_id, realm_id, id)
);

CREATE TABLE client_scopes (
    tenant_id uuid NOT NULL CONSTRAINT client_scopes_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    id uuid NOT NULL,
    name text NOT NULL,
    settings jsonb NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT client_scopes_name__name UNIQUE (tenant_id, realm_id, name),
    CONSTRAINT client_scopes_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE roles (
    tenant_id uuid NOT NULL CONSTRAINT roles_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    id uuid NOT NULL,
    client_id uuid,
    name text NOT NULL,
    description text,
    attributes jsonb NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT roles_name__name UNIQUE NULLS NOT DISTINCT (tenant_id, realm_id, client_id, name),
    CONSTRAINT roles_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT roles_client__client FOREIGN KEY (tenant_id, realm_id, client_id)
        REFERENCES clients (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE TABLE role_composites (
    tenant_id uuid NOT NULL CONSTRAINT role_composites_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    role_id uuid NOT NULL,
    composite_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, role_id, composite_id),
    CONSTRAINT role_composites_self__a_role_cannot_contain_itself CHECK (role_id <> composite_id),
    CONSTRAINT role_composites_role__role FOREIGN KEY (tenant_id, realm_id, role_id)
        REFERENCES roles (tenant_id, realm_id, id) ON DELETE CASCADE,
    CONSTRAINT role_composites_composite__role FOREIGN KEY (tenant_id, realm_id, composite_id)
        REFERENCES roles (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE TABLE client_scope_bindings (
    tenant_id uuid NOT NULL CONSTRAINT client_scope_bindings_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    client_id uuid NOT NULL,
    scope_id uuid NOT NULL,
    binding jsonb NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, client_id, scope_id),
    CONSTRAINT client_scope_bindings_client__client FOREIGN KEY (tenant_id, realm_id, client_id)
        REFERENCES clients (tenant_id, realm_id, id) ON DELETE CASCADE,
    CONSTRAINT client_scope_bindings_scope__client_scope FOREIGN KEY (tenant_id, realm_id, scope_id)
        REFERENCES client_scopes (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE TABLE client_role_scope_mappings (
    tenant_id uuid NOT NULL CONSTRAINT client_role_scope_mappings_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    client_id uuid NOT NULL,
    role_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, client_id, role_id),
    CONSTRAINT client_role_scope_mappings_client__client FOREIGN KEY (tenant_id, realm_id, client_id)
        REFERENCES clients (tenant_id, realm_id, id) ON DELETE CASCADE,
    CONSTRAINT client_role_scope_mappings_role__role FOREIGN KEY (tenant_id, realm_id, role_id)
        REFERENCES roles (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE TABLE scope_role_mappings (
    tenant_id uuid NOT NULL CONSTRAINT scope_role_mappings_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    scope_id uuid NOT NULL,
    role_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, scope_id, role_id),
    CONSTRAINT scope_role_mappings_scope__client_scope FOREIGN KEY (tenant_id, realm_id, scope_id)
        REFERENCES client_scopes (tenant_id, realm_id, id) ON DELETE CASCADE,
    CONSTRAINT scope_role_mappings_role__role FOREIGN KEY (tenant_id, realm_id, role_id)
        REFERENCES roles (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE TABLE identity_providers (
    tenant_id uuid NOT NULL CONSTRAINT identity_providers_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    id uuid NOT NULL,
    alias text NOT NULL,
    settings jsonb NOT NULL,
    first_broker_login_flow uuid,
    post_broker_login_flow uuid,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT identity_providers_alias__alias UNIQUE (tenant_id, realm_id, alias),
    CONSTRAINT identity_providers_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT identity_providers_first_broker__authentication_flow
        FOREIGN KEY (tenant_id, realm_id, first_broker_login_flow)
        REFERENCES authentication_flows (tenant_id, realm_id, id),
    CONSTRAINT identity_providers_post_broker__authentication_flow
        FOREIGN KEY (tenant_id, realm_id, post_broker_login_flow)
        REFERENCES authentication_flows (tenant_id, realm_id, id)
);

CREATE TABLE identity_provider_mappers (
    tenant_id uuid NOT NULL CONSTRAINT identity_provider_mappers_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    id uuid NOT NULL,
    identity_provider text NOT NULL,
    name text NOT NULL,
    settings jsonb NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT identity_provider_mappers_provider__identity_provider
        FOREIGN KEY (tenant_id, realm_id, identity_provider)
        REFERENCES identity_providers (tenant_id, realm_id, alias) ON DELETE CASCADE
);

CREATE TABLE organizations (
    tenant_id uuid NOT NULL CONSTRAINT organizations_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    id uuid NOT NULL,
    name text NOT NULL,
    alias text NOT NULL,
    settings jsonb NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT organizations_name__name UNIQUE (tenant_id, realm_id, name),
    CONSTRAINT organizations_alias__alias UNIQUE (tenant_id, realm_id, alias),
    CONSTRAINT organizations_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE organization_domains (
    tenant_id uuid NOT NULL CONSTRAINT organization_domains_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    domain text NOT NULL,
    organization_id uuid NOT NULL,
    verified boolean NOT NULL,
    identity_provider_id uuid,
    auto_redirect boolean NOT NULL,
    CONSTRAINT organization_domains_domain__domain PRIMARY KEY (tenant_id, realm_id, domain),
    CONSTRAINT organization_domains_organization__organization
        FOREIGN KEY (tenant_id, realm_id, organization_id)
        REFERENCES organizations (tenant_id, realm_id, id) ON DELETE CASCADE,
    CONSTRAINT organization_domains_provider__identity_provider
        FOREIGN KEY (tenant_id, realm_id, identity_provider_id)
        REFERENCES identity_providers (tenant_id, realm_id, id) ON DELETE SET NULL (identity_provider_id)
);

CREATE TABLE organization_identity_providers (
    tenant_id uuid NOT NULL CONSTRAINT organization_identity_providers_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    identity_provider_id uuid NOT NULL,
    auto_membership boolean NOT NULL,
    membership_type jsonb NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, organization_id, identity_provider_id),
    CONSTRAINT organization_identity_providers_organization__organization
        FOREIGN KEY (tenant_id, realm_id, organization_id)
        REFERENCES organizations (tenant_id, realm_id, id) ON DELETE CASCADE,
    CONSTRAINT organization_identity_providers_provider__identity_provider
        FOREIGN KEY (tenant_id, realm_id, identity_provider_id)
        REFERENCES identity_providers (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE TABLE groups (
    tenant_id uuid NOT NULL CONSTRAINT groups_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    id uuid NOT NULL,
    parent_id uuid,
    organization_id uuid,
    name text NOT NULL,
    description text,
    attributes jsonb NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT groups_name__name UNIQUE NULLS NOT DISTINCT (tenant_id, realm_id, parent_id, organization_id, name),
    CONSTRAINT groups_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT groups_parent__group FOREIGN KEY (tenant_id, realm_id, parent_id)
        REFERENCES groups (tenant_id, realm_id, id) ON DELETE CASCADE,
    CONSTRAINT groups_organization__organization FOREIGN KEY (tenant_id, realm_id, organization_id)
        REFERENCES organizations (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE TABLE group_role_mappings (
    tenant_id uuid NOT NULL CONSTRAINT group_role_mappings_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    group_id uuid NOT NULL,
    role_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, group_id, role_id),
    CONSTRAINT group_role_mappings_group__group FOREIGN KEY (tenant_id, realm_id, group_id)
        REFERENCES groups (tenant_id, realm_id, id) ON DELETE CASCADE,
    CONSTRAINT group_role_mappings_role__role FOREIGN KEY (tenant_id, realm_id, role_id)
        REFERENCES roles (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE TABLE users (
    tenant_id uuid NOT NULL CONSTRAINT users_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    id uuid NOT NULL,
    username text NOT NULL,
    email text,
    email_verified boolean NOT NULL,
    email_key text,
    first_name text,
    last_name text,
    enabled boolean NOT NULL,
    federation_component_id uuid,
    service_account_client_id uuid,
    attributes jsonb NOT NULL,
    required_actions jsonb NOT NULL,
    revoked_before timestamptz,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT users_username__username UNIQUE (tenant_id, realm_id, username),
    CONSTRAINT users_email_key__email UNIQUE (tenant_id, realm_id, email_key),
    CONSTRAINT users_service_account__service_account UNIQUE (tenant_id, realm_id, service_account_client_id),
    CONSTRAINT users_origin__single_origin
        CHECK (federation_component_id IS NULL OR service_account_client_id IS NULL),
    CONSTRAINT users_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT users_federation__component FOREIGN KEY (tenant_id, realm_id, federation_component_id)
        REFERENCES components (tenant_id, realm_id, id) ON DELETE CASCADE,
    CONSTRAINT users_service_account__client FOREIGN KEY (tenant_id, realm_id, service_account_client_id)
        REFERENCES clients (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE INDEX users_email ON users (tenant_id, realm_id, email);

CREATE TABLE user_role_mappings (
    tenant_id uuid NOT NULL CONSTRAINT user_role_mappings_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    user_id uuid NOT NULL,
    role_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, user_id, role_id),
    CONSTRAINT user_role_mappings_user__user FOREIGN KEY (tenant_id, realm_id, user_id)
        REFERENCES users (tenant_id, realm_id, id) ON DELETE CASCADE,
    CONSTRAINT user_role_mappings_role__role FOREIGN KEY (tenant_id, realm_id, role_id)
        REFERENCES roles (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE INDEX user_role_mappings_role ON user_role_mappings (tenant_id, realm_id, role_id);

CREATE TABLE user_group_memberships (
    tenant_id uuid NOT NULL CONSTRAINT user_group_memberships_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    user_id uuid NOT NULL,
    group_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, user_id, group_id),
    CONSTRAINT user_group_memberships_user__user FOREIGN KEY (tenant_id, realm_id, user_id)
        REFERENCES users (tenant_id, realm_id, id) ON DELETE CASCADE,
    CONSTRAINT user_group_memberships_group__group FOREIGN KEY (tenant_id, realm_id, group_id)
        REFERENCES groups (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE INDEX user_group_memberships_group ON user_group_memberships (tenant_id, realm_id, group_id);

CREATE TABLE organization_members (
    tenant_id uuid NOT NULL CONSTRAINT organization_members_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    user_id uuid NOT NULL,
    membership_type jsonb NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, organization_id, user_id),
    CONSTRAINT organization_members_organization__organization
        FOREIGN KEY (tenant_id, realm_id, organization_id)
        REFERENCES organizations (tenant_id, realm_id, id) ON DELETE CASCADE,
    CONSTRAINT organization_members_user__user FOREIGN KEY (tenant_id, realm_id, user_id)
        REFERENCES users (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE TABLE credentials (
    tenant_id uuid NOT NULL CONSTRAINT credentials_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    id uuid NOT NULL,
    user_id uuid NOT NULL,
    label text,
    data jsonb NOT NULL,
    created_at timestamptz NOT NULL,
    version bigint NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT credentials_user__user FOREIGN KEY (tenant_id, realm_id, user_id)
        REFERENCES users (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE TABLE federated_identities (
    tenant_id uuid NOT NULL CONSTRAINT federated_identities_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    user_id uuid NOT NULL,
    identity_provider text NOT NULL,
    subject text NOT NULL,
    username text,
    token text,
    CONSTRAINT federated_identities_link__identity_provider
        PRIMARY KEY (tenant_id, realm_id, user_id, identity_provider),
    CONSTRAINT federated_identities_subject__subject UNIQUE (tenant_id, realm_id, identity_provider, subject),
    CONSTRAINT federated_identities_user__user FOREIGN KEY (tenant_id, realm_id, user_id)
        REFERENCES users (tenant_id, realm_id, id) ON DELETE CASCADE,
    CONSTRAINT federated_identities_provider__identity_provider
        FOREIGN KEY (tenant_id, realm_id, identity_provider)
        REFERENCES identity_providers (tenant_id, realm_id, alias) ON DELETE CASCADE
);

CREATE TABLE user_consents (
    tenant_id uuid NOT NULL CONSTRAINT user_consents_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    user_id uuid NOT NULL,
    client_id uuid NOT NULL,
    granted_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CONSTRAINT user_consents_client__client_id PRIMARY KEY (tenant_id, realm_id, user_id, client_id),
    CONSTRAINT user_consents_user__user FOREIGN KEY (tenant_id, realm_id, user_id)
        REFERENCES users (tenant_id, realm_id, id) ON DELETE CASCADE,
    CONSTRAINT user_consents_client__client FOREIGN KEY (tenant_id, realm_id, client_id)
        REFERENCES clients (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE TABLE user_consent_scopes (
    tenant_id uuid NOT NULL CONSTRAINT user_consent_scopes_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    user_id uuid NOT NULL,
    client_id uuid NOT NULL,
    scope_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, user_id, client_id, scope_id),
    CONSTRAINT user_consent_scopes_consent__user_consent FOREIGN KEY (tenant_id, realm_id, user_id, client_id)
        REFERENCES user_consents (tenant_id, realm_id, user_id, client_id) ON DELETE CASCADE,
    CONSTRAINT user_consent_scopes_scope__client_scope FOREIGN KEY (tenant_id, realm_id, scope_id)
        REFERENCES client_scopes (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE TABLE required_actions (
    tenant_id uuid NOT NULL CONSTRAINT required_actions_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    id uuid NOT NULL,
    alias text NOT NULL,
    name text NOT NULL,
    priority integer NOT NULL,
    settings jsonb NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT required_actions_alias__alias UNIQUE (tenant_id, realm_id, alias),
    CONSTRAINT required_actions_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE realm_default_groups (
    tenant_id uuid NOT NULL CONSTRAINT realm_default_groups_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    group_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, group_id),
    CONSTRAINT realm_default_groups_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT realm_default_groups_group__group FOREIGN KEY (tenant_id, realm_id, group_id)
        REFERENCES groups (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE TABLE realm_default_client_scopes (
    tenant_id uuid NOT NULL CONSTRAINT realm_default_client_scopes_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    scope_id uuid NOT NULL,
    binding jsonb NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, scope_id),
    CONSTRAINT realm_default_client_scopes_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT realm_default_client_scopes_scope__client_scope FOREIGN KEY (tenant_id, realm_id, scope_id)
        REFERENCES client_scopes (tenant_id, realm_id, id) ON DELETE CASCADE
);

ALTER TABLE realms
    ADD CONSTRAINT realms_default_role__role FOREIGN KEY (tenant_id, id, default_role_id)
        REFERENCES roles (tenant_id, realm_id, id) ON DELETE SET NULL (default_role_id),
    ADD CONSTRAINT realms_browser_flow__authentication_flow FOREIGN KEY (tenant_id, id, browser_flow)
        REFERENCES authentication_flows (tenant_id, realm_id, id),
    ADD CONSTRAINT realms_registration_flow__authentication_flow FOREIGN KEY (tenant_id, id, registration_flow)
        REFERENCES authentication_flows (tenant_id, realm_id, id),
    ADD CONSTRAINT realms_reset_credentials_flow__authentication_flow
        FOREIGN KEY (tenant_id, id, reset_credentials_flow)
        REFERENCES authentication_flows (tenant_id, realm_id, id),
    ADD CONSTRAINT realms_client_authentication_flow__authentication_flow
        FOREIGN KEY (tenant_id, id, client_authentication_flow)
        REFERENCES authentication_flows (tenant_id, realm_id, id),
    ADD CONSTRAINT realms_first_broker_login_flow__authentication_flow
        FOREIGN KEY (tenant_id, id, first_broker_login_flow)
        REFERENCES authentication_flows (tenant_id, realm_id, id);
