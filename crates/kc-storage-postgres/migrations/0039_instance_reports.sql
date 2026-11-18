-- What the instances sharing the database last reported of themselves, one row each: system
-- data, seen by tenant management transactions (`kc.system`) only.
CREATE TABLE instance_reports (
    instance uuid PRIMARY KEY,
    reported_at timestamptz NOT NULL,
    data jsonb NOT NULL
);

CREATE INDEX instance_reports_reported_at ON instance_reports (reported_at);

ALTER TABLE instance_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE instance_reports FORCE ROW LEVEL SECURITY;
CREATE POLICY system_only ON instance_reports
    USING (current_setting('kc.system', true) = 'on')
    WITH CHECK (current_setting('kc.system', true) = 'on');
