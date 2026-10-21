-- User sessions record when the user last authenticated and what the session proved.
ALTER TABLE user_sessions ADD COLUMN authenticated_at timestamptz;

UPDATE user_sessions
SET authenticated_at = started_at,
    state = state || '{"assurance": {"levels": {}, "methods": []}}'::jsonb;

ALTER TABLE user_sessions ALTER COLUMN authenticated_at SET NOT NULL;

-- Logins in progress start over (from their restart cookie): their state lacks the requested
-- level and what the steps proved.
DELETE FROM authentication_sessions;
