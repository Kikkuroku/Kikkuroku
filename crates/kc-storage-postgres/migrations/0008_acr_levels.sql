-- Realms and clients map acr values to levels of authentication; clients name default values.
UPDATE realms
SET settings = settings || '{"acr_levels": {}}'::jsonb
WHERE NOT (settings ? 'acr_levels');

UPDATE clients
SET settings = jsonb_set(
    settings,
    '{protocol,open_id_connect}',
    (settings #> '{protocol,open_id_connect}')
        || '{"acr_levels": {}, "default_acr_values": []}'::jsonb
)
WHERE (settings #> '{protocol,open_id_connect}') IS NOT NULL
    AND NOT ((settings #> '{protocol,open_id_connect}') ? 'acr_levels');
