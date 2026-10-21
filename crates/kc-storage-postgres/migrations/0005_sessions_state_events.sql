CREATE TABLE user_sessions (
    tenant_id uuid NOT NULL CONSTRAINT user_sessions_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    id uuid NOT NULL,
    user_id uuid NOT NULL,
    kind jsonb NOT NULL,
    started_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    state jsonb NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT user_sessions_user__user FOREIGN KEY (tenant_id, realm_id, user_id)
        REFERENCES users (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE INDEX user_sessions_user ON user_sessions (tenant_id, realm_id, user_id);
CREATE INDEX user_sessions_expiry ON user_sessions (tenant_id, expires_at);

CREATE TABLE client_sessions (
    tenant_id uuid NOT NULL CONSTRAINT client_sessions_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    user_session_id uuid NOT NULL,
    client_id uuid NOT NULL,
    started_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    state jsonb NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, user_session_id, client_id),
    CONSTRAINT client_sessions_user_session__user_session FOREIGN KEY (tenant_id, realm_id, user_session_id)
        REFERENCES user_sessions (tenant_id, realm_id, id) ON DELETE CASCADE,
    CONSTRAINT client_sessions_client__client FOREIGN KEY (tenant_id, realm_id, client_id)
        REFERENCES clients (tenant_id, realm_id, id) ON DELETE CASCADE
);

CREATE INDEX client_sessions_expiry ON client_sessions (tenant_id, expires_at);

CREATE TABLE single_use_entries (
    tenant_id uuid NOT NULL CONSTRAINT single_use_entries_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    key text NOT NULL,
    value jsonb NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, key),
    CONSTRAINT single_use_entries_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX single_use_entries_expiry ON single_use_entries (tenant_id, expires_at);

CREATE TABLE login_failures (
    tenant_id uuid NOT NULL CONSTRAINT login_failures_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    user_id uuid NOT NULL,
    state jsonb NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, user_id),
    CONSTRAINT login_failures_user__user FOREIGN KEY (tenant_id, realm_id, user_id)
        REFERENCES users (tenant_id, realm_id, id) ON DELETE CASCADE
);

-- Events reference users, clients and sessions without constraints: they outlive them.
CREATE TABLE login_events (
    tenant_id uuid NOT NULL CONSTRAINT login_events_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    id uuid NOT NULL,
    time timestamptz NOT NULL,
    kind jsonb NOT NULL,
    user_id uuid,
    client_id text,
    data jsonb NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT login_events_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX login_events_time ON login_events (tenant_id, realm_id, time);

CREATE TABLE admin_events (
    tenant_id uuid NOT NULL CONSTRAINT admin_events_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    id uuid NOT NULL,
    time timestamptz NOT NULL,
    operation jsonb NOT NULL,
    resource jsonb NOT NULL,
    actor_user_id uuid,
    data jsonb NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, id),
    CONSTRAINT admin_events_realm__realm FOREIGN KEY (tenant_id, realm_id)
        REFERENCES realms (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX admin_events_time ON admin_events (tenant_id, realm_id, time);

DO $$
DECLARE
    tenant_table text;
BEGIN
    FOREACH tenant_table IN ARRAY ARRAY[
        'user_sessions', 'client_sessions', 'single_use_entries', 'login_failures', 'login_events',
        'admin_events'
    ] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tenant_table);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tenant_table);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I USING (tenant_id = kc_current_tenant())',
            tenant_table
        );
    END LOOP;
END
$$;
