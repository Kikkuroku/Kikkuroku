-- The history of one entity: admin events of its resource path and the paths below it, matched
-- exactly or as a prefix (LIKE 'clients/1/%'), which text_pattern_ops lets the index answer
-- whatever the database's collation.
CREATE INDEX admin_events_resource_path
    ON admin_events (tenant_id, realm_id, (data ->> 'resource_path') text_pattern_ops);
