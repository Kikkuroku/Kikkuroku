-- The display name is searched, so it becomes a column instead of a JSON field.
ALTER TABLE identity_providers ADD COLUMN display_name text;

UPDATE identity_providers
SET display_name = settings ->> 'display_name',
    settings = settings - 'display_name';
