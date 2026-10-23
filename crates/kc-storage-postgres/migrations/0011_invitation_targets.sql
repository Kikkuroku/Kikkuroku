-- Invitations lead to a client and one of its redirect URIs. Invitations made before could not be
-- accepted, so they are dropped rather than given a made-up target.
DELETE FROM organization_invitations;

ALTER TABLE organization_invitations
    ADD COLUMN client_id uuid NOT NULL,
    ADD COLUMN redirect_uri text NOT NULL;
