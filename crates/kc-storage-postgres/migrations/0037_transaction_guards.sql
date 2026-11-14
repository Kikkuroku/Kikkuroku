-- Rows transactions update to take turns on a count that gates a creation (a quota, a user's
-- session limit): under REPEATABLE READ, the second of two updating the same row fails as a
-- serialization failure and is retried with the first one's rows in view.
CREATE TABLE transaction_guards (
    tenant_id uuid NOT NULL CONSTRAINT transaction_guards_tenant__tenant REFERENCES tenants ON DELETE CASCADE,
    key text NOT NULL,
    turns bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, key)
);

ALTER TABLE transaction_guards ENABLE ROW LEVEL SECURITY;
ALTER TABLE transaction_guards FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON transaction_guards USING (tenant_id = kc_current_tenant());
