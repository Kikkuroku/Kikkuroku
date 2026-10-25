-- Identity providers own the role grants and group memberships their mappers made, so that
-- synchronizing logins take away only those. Grants made otherwise have no owner; deleting a
-- provider leaves its grants without one.
ALTER TABLE user_role_mappings
    ADD COLUMN owner text,
    ADD CONSTRAINT user_role_mappings_owner__identity_provider
        FOREIGN KEY (tenant_id, realm_id, owner)
        REFERENCES identity_providers (tenant_id, realm_id, alias) ON DELETE SET NULL (owner);

ALTER TABLE user_group_memberships
    ADD COLUMN owner text,
    ADD CONSTRAINT user_group_memberships_owner__identity_provider
        FOREIGN KEY (tenant_id, realm_id, owner)
        REFERENCES identity_providers (tenant_id, realm_id, alias) ON DELETE SET NULL (owner);

CREATE INDEX user_role_mappings_owner
    ON user_role_mappings (tenant_id, realm_id, owner) WHERE owner IS NOT NULL;
CREATE INDEX user_group_memberships_owner
    ON user_group_memberships (tenant_id, realm_id, owner) WHERE owner IS NOT NULL;
