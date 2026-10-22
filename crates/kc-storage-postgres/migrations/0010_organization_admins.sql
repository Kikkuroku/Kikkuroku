-- Members may administer their organization; JSON `null` for members who do not.
ALTER TABLE organization_members ADD COLUMN admin jsonb NOT NULL DEFAULT 'null';
