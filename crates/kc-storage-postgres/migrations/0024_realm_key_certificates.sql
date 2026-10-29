-- The certificate of an asymmetric key's public key, standard base64 of its DER.
ALTER TABLE realm_keys ADD COLUMN certificate text;
