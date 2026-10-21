# kc-storage-postgres

PostgreSQL (15+) backend of the `kc-storage` SPI.

```rust
let store = PgStore::connect("postgres://kc_app:…@db/keycloak").await?;
store.migrate().await?;
```

Connect as a role that **owns the schema but is neither superuser nor `BYPASSRLS`** —
otherwise row-level security silently does not apply.

## Schema

- Every table has `tenant_id` (FK to `tenants`, `ON DELETE CASCADE`). Realm-scoped tables use the
  key `(tenant_id, realm_id, id)` and every foreign key includes `tenant_id` and `realm_id`, so a
  row can only reference rows of its own tenant and realm.
- Value objects (realm settings, client authentication/protocol settings, protocol mappers, flow
  steps, credential data, component config) are JSONB columns written with serde.
- References to other aggregates are join tables or FK columns whose actions implement the
  storage contract: `CASCADE` for dependents and memberships, `SET NULL (column)` for optional
  links (realm default role, organization domain IdP), `NO ACTION` for flow bindings (deleting a
  bound flow fails). Mappers and federated identities reference identity providers by alias.
- Constraint names end in `__<label>` (referenced entity, unique field or check rule);
  `src/error.rs` maps SQLSTATE + label to `StorageError` kinds.
- Realm key material is stored unencrypted (JSONB) for now; encryption at rest comes later.
- Lists sort with `COLLATE "C"` to match Rust's byte-wise string order. E-mail uniqueness uses
  `users.email_key`, set only while the realm requires unique e-mails.

## Isolation

- Every table has `ENABLE` + `FORCE ROW LEVEL SECURITY` with the policy
  `tenant_id = kc.tenant_id`. `Store::begin(tenant)` opens a `REPEATABLE READ` transaction and
  sets `kc.tenant_id` for it; `begin_system` sets `kc.system`, which only unlocks `tenants`.
- Foreign-key checks and cascades run as the table owner without forced RLS (PostgreSQL's
  referential-integrity triggers), so deleting a tenant cascades through all tenant tables;
  `tests/row_level_security` verifies it. Its `seed` writes a row into every tenant table, and the
  tests fail for any table without rows or without forced RLS — extend `seed` with new tables.
- RLS guards against application bugs, not against hostile SQL: any session of the app role can
  set `kc.tenant_id`.
- Each repository write runs in a savepoint, so a failed operation leaves the transaction usable;
  serialization failures surface as retryable `Conflict` errors.

## Tests

`cargo test -p kc-storage-postgres` starts a `postgres:17-alpine` container per test (Docker
required). Set `KC_TEST_DATABASE_URL` to a superuser URL to use an existing server instead; each
test then gets its own database.
