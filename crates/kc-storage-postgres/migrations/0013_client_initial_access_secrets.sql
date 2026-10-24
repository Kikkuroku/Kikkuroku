-- Initial access tokens are `{id}.{secret}`; only the secret's hash is stored. No token could be
-- handed out before, so existing entries are dropped rather than given a secret nobody knows.
DELETE FROM client_initial_access;

ALTER TABLE client_initial_access ADD COLUMN secret text NOT NULL;
