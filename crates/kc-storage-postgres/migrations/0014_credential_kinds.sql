-- The kind of each credential, so users can be found by the credentials they hold. A WebAuthn
-- credential flagged as a passkey is a passkey; every other kind is the data's single key.
ALTER TABLE credentials ADD COLUMN kind jsonb;

UPDATE credentials SET kind = to_jsonb(
    CASE
        WHEN (data -> 'web_authn' ->> 'passkey')::boolean THEN 'passkey'
        ELSE (SELECT key FROM jsonb_object_keys(data) AS key LIMIT 1)
    END
);

ALTER TABLE credentials ALTER COLUMN kind SET NOT NULL;

CREATE INDEX credentials_user_kind ON credentials (tenant_id, realm_id, user_id, kind);
