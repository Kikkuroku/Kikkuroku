-- Which roles a role supervises: its holders hand them out and administer their holders when
-- acting through fine-grained permissions. Removing either role removes the link.
CREATE TABLE role_supervisions (
    tenant_id uuid NOT NULL CONSTRAINT role_supervisions_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    role_id uuid NOT NULL,
    supervised_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, role_id, supervised_id),
    CONSTRAINT role_supervisions_role__role FOREIGN KEY (tenant_id, realm_id, role_id)
        REFERENCES roles (tenant_id, realm_id, id) ON DELETE CASCADE,
    CONSTRAINT role_supervisions_supervised__role FOREIGN KEY (tenant_id, realm_id, supervised_id)
        REFERENCES roles (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE INDEX role_supervisions_supervised ON role_supervisions (tenant_id, realm_id, supervised_id);

ALTER TABLE role_supervisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE role_supervisions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON role_supervisions USING (tenant_id = kc_current_tenant());
