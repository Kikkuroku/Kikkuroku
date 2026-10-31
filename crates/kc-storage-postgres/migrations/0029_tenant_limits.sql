-- What each tenant may use where it differs from the server's defaults: request rates on each
-- instance. Empty means the defaults.
ALTER TABLE tenants ADD COLUMN limits jsonb NOT NULL DEFAULT '{}'::jsonb;
