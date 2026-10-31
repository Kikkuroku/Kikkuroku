-- The id an imported user has at its federation provider, such as an LDAP entry's UUID.
ALTER TABLE users ADD COLUMN federation_external_id text;
ALTER TABLE users ADD CONSTRAINT users_federation_link__complete_federation_link
    CHECK ((federation_component_id IS NULL) = (federation_external_id IS NULL));
ALTER TABLE users ADD CONSTRAINT users_federation_link__federation_link
    UNIQUE (tenant_id, realm_id, federation_component_id, federation_external_id);
