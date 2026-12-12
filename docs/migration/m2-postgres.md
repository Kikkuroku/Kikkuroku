---
title: "M2 - PostgreSQL (kc-storage-postgres)"
sidebar:
  label: "M2 - PostgreSQL"
  order: 2
---

Replaces Keycloak's JPA/Hibernate storage and Liquibase changelogs. Schema and isolation details:
[`crates/kc-storage-postgres/README.md`](../../crates/kc-storage-postgres/README.md).

| Keycloak | Kikkuroku |
|----------|-------------|
| JPA entities, one table per attribute bag (`*_ATTRIBUTE`) | aggregate tables with JSONB value groups, join tables only for references |
| Liquibase changelogs | embedded `sqlx` migrations |
| `REALM_ID` columns, FKs without tenant | `tenant_id` on every row, composite FKs `(tenant_id, realm_id, ...)` |
| Isolation by application code | row-level security (`FORCE`) bound per transaction |
| Top-level group parent `' '` | `NULL` with `NULLS NOT DISTINCT` uniqueness |
| `EMAIL_CONSTRAINT` random-UUID trick | `email_key`, set only while the realm requires unique e-mails |
| `READ COMMITTED` + JPA optimistic locking on some entities | `REPEATABLE READ`; conflicts surface as retryable errors |

Operational notes:

- PostgreSQL 15+ (`ON DELETE SET NULL (column)`, `NULLS NOT DISTINCT`).
- The application role must not be superuser or `BYPASSRLS`: PostgreSQL applies no policy to
  such a role, silently. Startup checks it once the schema is there
  (`PgStore::verify_isolation`: `row_security_active` on a tenant table) and refuses to serve
  (`IsolationBypassed`); `storage.privileged_role = "warn"` starts anyway with a warning, for
  development only. `kc-server migrate` is not checked: the migrating role serves no requests.
  The role owns the schema, or, for least
  privilege, only reads and writes rows while another role owns and migrates the schema; the
  Helm chart's migrate job then connects as that role (`migrations.databaseUrlKey`). Grants:
  [`crates/kc-storage-postgres/README.md`](../../crates/kc-storage-postgres/README.md).
  Keycloak migrates at startup as the user it serves with, unless its migration strategy is
  `manual`.
- Client certificates in place of a password: `sslmode=verify-full`, `sslrootcert`, `sslcert`
  and `sslkey` in the URL (PostgreSQL's `cert` authentication). The files are read at every new
  connection, so renewed certificates take effect without a restart.
- RLS protects against application bugs; it is not a boundary against arbitrary SQL from the
  application role.
- Job leases live in `job_leases` (`0028`), seen by system transactions only: one
  `INSERT … ON CONFLICT (job) DO UPDATE … WHERE` takes a free or expired lease, or renews the
  holder's, and returns a row when it did; a concurrent taker fails with a serialization error
  (retryable) or sees the lease taken.
- Cache invalidation between instances uses `LISTEN/NOTIFY` on the store's database
  (`PgInvalidationBus`, see [m2-cache.md](m2-cache.md#several-instances)).
- Secrets are sealed with per-tenant data keys when key encryption keys are configured
  (`PgStore::with_encryption`, [m3-crypto.md](m3-crypto.md#secrets-at-rest-m22)), each for
  its tenant, column and row; with keys configured, unsealed stored secrets are refused unless
  `UnsealedSecrets::Accepted`.
- `PgStore::connect(url, &PoolSettings)`: pool size, acquire, idle and lifetime timeouts, and
  per session `statement_timeout`, `lock_timeout`, `idle_in_transaction_session_timeout`,
  server-side TCP keepalives and `application_name = kikkuroku`. A new connection that leads
  to a standby (`pg_is_in_recovery()`) is closed, and the pool connects again. Connection-level
  failures (I/O, pool timeout, class 08, `57P01`-`57P03`, `25006`, class 53, `57014`) are
  `Unavailable`; see [m21-ha.md](m21-ha.md#database-outages).
- Migrations: `PgStore::migrate` applies those of this build under `sqlx`'s advisory lock and
  tolerates migrations of newer builds; `PgStore::verify_schema` checks that every migration of
  this build is applied with its contents ([m21-ha.md](m21-ha.md#upgrades-without-downtime)).
- Not done yet: query-driven indexes.
