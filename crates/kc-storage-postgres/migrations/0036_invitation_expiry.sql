-- The purge job deletes expired invitations of every realm of a tenant.
CREATE INDEX organization_invitations_expiry ON organization_invitations (tenant_id, expires_at);
