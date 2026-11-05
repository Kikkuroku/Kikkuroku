-- The images of realms' theme settings (the logo, the panel's picture), stored once per realm
-- under the SHA-256 of their bytes and deleted with the realm.
CREATE TABLE theme_images (
    tenant_id uuid NOT NULL CONSTRAINT theme_images_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    digest text NOT NULL,
    image_type jsonb NOT NULL,
    content bytea NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, digest),
    CONSTRAINT theme_images_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE
);

ALTER TABLE theme_images ENABLE ROW LEVEL SECURITY;
ALTER TABLE theme_images FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON theme_images USING (tenant_id = kc_current_tenant());
