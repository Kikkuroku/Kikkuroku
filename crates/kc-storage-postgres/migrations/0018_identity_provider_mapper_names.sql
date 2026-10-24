-- Mapper names are unique within their identity provider, so realm documents name them.
ALTER TABLE identity_provider_mappers
    ADD CONSTRAINT identity_provider_mappers_name__name
        UNIQUE (tenant_id, realm_id, identity_provider, name);
