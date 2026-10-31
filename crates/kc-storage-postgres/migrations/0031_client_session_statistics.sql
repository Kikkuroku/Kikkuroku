-- A client session's realm and client determine its tenant, and a realm's client sessions mostly
-- belong to few clients. Without these statistics the planner multiplies the three columns'
-- selectivities, estimates a single row behind the client index and reads every session of the
-- client to find one by its primary key.
CREATE STATISTICS client_sessions_scope (dependencies) ON tenant_id, realm_id, client_id
    FROM client_sessions;
