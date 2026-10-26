-- WebAuthn credential ids, to find a security key or passkey by its id and to keep the ids
-- unique within a realm: WebAuthn refuses registering a credential id any user has.
ALTER TABLE credentials ADD COLUMN webauthn_id text;

UPDATE credentials
SET webauthn_id = data -> 'web_authn' ->> 'credential_id'
WHERE data ? 'web_authn';

CREATE UNIQUE INDEX credentials__webauthn_id ON credentials (tenant_id, realm_id, webauthn_id)
    WHERE webauthn_id IS NOT NULL;
