-- Organizations' theme settings have images too: an image belongs to its realm or, with
-- `organization_id`, to one organization of it, and goes with its owner. A digest is stored once
-- per owner.
ALTER TABLE theme_images ADD COLUMN organization_id uuid;
ALTER TABLE theme_images DROP CONSTRAINT theme_images_pkey;
ALTER TABLE theme_images ADD CONSTRAINT theme_images_owner__digest
    UNIQUE NULLS NOT DISTINCT (tenant_id, realm_id, organization_id, digest);
ALTER TABLE theme_images ADD CONSTRAINT theme_images_organization__organization
    FOREIGN KEY (tenant_id, realm_id, organization_id)
    REFERENCES organizations (tenant_id, realm_id, id) ON DELETE CASCADE;
