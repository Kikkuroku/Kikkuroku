-- User federation providers own the role grants and group memberships their mappers made, as
-- identity providers do. A grant has one owner at most; deleting the owner leaves it without one.
ALTER TABLE user_role_mappings RENAME COLUMN owner TO owner_identity_provider;
ALTER TABLE user_role_mappings
    ADD COLUMN owner_federation uuid,
    ADD CONSTRAINT user_role_mappings_owner_federation__component
        FOREIGN KEY (tenant_id, realm_id, owner_federation)
        REFERENCES components (tenant_id, realm_id, id) ON DELETE SET NULL (owner_federation),
    ADD CONSTRAINT user_role_mappings_one_owner
        CHECK (num_nonnulls(owner_identity_provider, owner_federation) <= 1);

ALTER TABLE user_group_memberships RENAME COLUMN owner TO owner_identity_provider;
ALTER TABLE user_group_memberships
    ADD COLUMN owner_federation uuid,
    ADD CONSTRAINT user_group_memberships_owner_federation__component
        FOREIGN KEY (tenant_id, realm_id, owner_federation)
        REFERENCES components (tenant_id, realm_id, id) ON DELETE SET NULL (owner_federation),
    ADD CONSTRAINT user_group_memberships_one_owner
        CHECK (num_nonnulls(owner_identity_provider, owner_federation) <= 1);

CREATE INDEX user_role_mappings_owner_federation
    ON user_role_mappings (tenant_id, realm_id, owner_federation)
    WHERE owner_federation IS NOT NULL;
CREATE INDEX user_group_memberships_owner_federation
    ON user_group_memberships (tenant_id, realm_id, owner_federation)
    WHERE owner_federation IS NOT NULL;
