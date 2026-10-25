-- Back-channel logouts from identity providers find the sessions they signed in by the
-- provider's session id or subject, so the provider session leaves the session state.
ALTER TABLE user_sessions
    ADD COLUMN broker_provider text,
    ADD COLUMN broker_session_id text,
    ADD COLUMN broker_subject text,
    ADD CONSTRAINT user_sessions_broker__subject
        CHECK ((broker_provider IS NULL) = (broker_subject IS NULL));

UPDATE user_sessions
SET broker_provider = state -> 'broker' ->> 'identity_provider',
    broker_session_id = state -> 'broker' ->> 'session_id',
    broker_subject = state -> 'broker' ->> 'subject'
WHERE jsonb_typeof(state -> 'broker') = 'object';

UPDATE user_sessions SET state = state - 'broker' WHERE state ? 'broker';

CREATE INDEX user_sessions_broker_session
    ON user_sessions (tenant_id, realm_id, broker_provider, broker_session_id)
    WHERE broker_provider IS NOT NULL;
CREATE INDEX user_sessions_broker_subject
    ON user_sessions (tenant_id, realm_id, broker_provider, broker_subject)
    WHERE broker_provider IS NOT NULL;
