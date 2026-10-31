-- Leases of the jobs one instance runs at a time: system data, seen by tenant management
-- transactions (`kc.system`) only.
CREATE TABLE job_leases (
    job text PRIMARY KEY CONSTRAINT job_leases_job__length CHECK (char_length(job) BETWEEN 1 AND 128),
    holder uuid NOT NULL,
    expires_at timestamptz NOT NULL
);

ALTER TABLE job_leases ENABLE ROW LEVEL SECURITY;
ALTER TABLE job_leases FORCE ROW LEVEL SECURITY;
CREATE POLICY system_only ON job_leases
    USING (current_setting('kc.system', true) = 'on')
    WITH CHECK (current_setting('kc.system', true) = 'on');
