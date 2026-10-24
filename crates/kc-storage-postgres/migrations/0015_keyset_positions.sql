-- Keyset listings: events newest first by (time, id), user sessions oldest first by
-- (started_at, id), and the sessions a client takes part in.
DROP INDEX login_events_time;
CREATE INDEX login_events_position ON login_events (tenant_id, realm_id, time, id);

DROP INDEX admin_events_time;
CREATE INDEX admin_events_position ON admin_events (tenant_id, realm_id, time, id);

CREATE INDEX user_sessions_position ON user_sessions (tenant_id, realm_id, started_at, id);

CREATE INDEX client_sessions_client ON client_sessions (tenant_id, realm_id, client_id);
