# kc-storage-postgres

PostgreSQL (15+) backend of the `kc-storage` SPI.

```rust
let store = PgStore::connect("postgres://kc_app:…@db/keycloak").await?;
store.migrate().await?;
```

Connect as a role that is **neither superuser nor `BYPASSRLS`** - otherwise row-level security
silently does not apply. The role either owns the schema and migrates it, or, for least
privilege, only reads and writes rows while another role owns the schema and migrates it
(`PgStore::migrate`, `kc-server migrate`). The owner's default privileges give the server's role
its rights on every table the migrations create:

```sql
-- as a superuser
CREATE ROLE kc_migrator LOGIN PASSWORD '…';
CREATE ROLE kc_server LOGIN PASSWORD '…';
CREATE DATABASE keycloak OWNER kc_migrator;
-- in keycloak, as kc_migrator, before the first migration
ALTER DEFAULT PRIVILEGES GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO kc_server;
ALTER DEFAULT PRIVILEGES GRANT USAGE, SELECT ON SEQUENCES TO kc_server;
```

A schema migrated before the split grants the same on what exists (`GRANT … ON ALL TABLES IN
SCHEMA public`, `… ON ALL SEQUENCES IN SCHEMA public`), its owner becoming the migrating role.
PostgreSQL 15 and later grant other roles no `CREATE` on `public`, so the server's role changes
no schema; the server then only verifies it (`verify_schema`). `tests/roles` and the
`least_privilege` run of the storage contract hold the store to that.

## SQL

Statements are built with `sea-query` from the identifiers in `src/schema.rs` (one `Iden` enum per
table, generic helpers in `src/sql.rs`) and run through `sea-query-sqlx`; every value is a bind
parameter. Hand-written SQL exists only in `migrations/` and in `BEGIN ISOLATION LEVEL
REPEATABLE READ` (`src/vocabulary.rs`), since `sea-query` has no transaction statements and
`sqlx` takes the opening statement as text. The test setup (`tests/support`) creates the
roles, the per-test databases and the default privileges with raw DDL for the same reason.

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
- With `PgStore::with_encryption`, every `Secret` in a row (JSONB values and the brokered token
  column) is sealed with the tenant's newest data key (`data_keys`, wrapped by a key encryption
  key); `src/sealing/` runs each operation's (de)serialization with its transaction's sealing.
  `PgStore` implements `kc_storage::Rekeying` (`src/sealing/reseal`, `src/sealing/rotation.rs`):
  repositories list their secret columns (`repos::secret_columns`), which rekeying reseals page
  by page. Format and behaviour: `docs/migration/m3-crypto.md`.
- Lists sort by `convert_to(column, 'UTF8')`, i.e. byte-wise like Rust's string order and
  independent of the database collation. E-mail uniqueness uses `users.email_key`, set only
  while the realm requires unique e-mails.
- Identity provider display names live in their own column (searchable), the rest of the
  provider settings in JSONB.
- Authentication sessions keep the authorization request, flow progress, required actions and
  notes in one JSONB `state`; `version` implements optimistic locking.

## Isolation

- Every table has `ENABLE` + `FORCE ROW LEVEL SECURITY` with the policy
  `tenant_id = kc.tenant_id`. `Store::begin(tenant)` opens a `REPEATABLE READ` transaction and
  sets `kc.tenant_id` for it; `begin_system` sets `kc.system`, which only unlocks `tenants`.
- Foreign-key checks and cascades run as the table owner without forced RLS (PostgreSQL's
  referential-integrity triggers), so deleting a tenant cascades through all tenant tables;
  `tests/row_level_security` verifies it. Its `seed` writes a row into every tenant table, and the
  tests fail for any table without rows or without forced RLS - extend `seed` with new tables.
  The tests seed through a sealing store, so `data_keys` has rows too.
- RLS guards against application bugs, not against hostile SQL: any session of the app role can
  set `kc.tenant_id`.
- `TenantTransaction::guard` upserts the key's row of `transaction_guards`, adding a turn: of two
  transactions guarding a key, the second blocks until the first ends and then fails with a
  serialization failure, so a count taken after guarding sees every creation it gates.
- Each repository write runs in a nested `sqlx` transaction (a savepoint), so a failed operation
  leaves the transaction usable; serialization failures and `NOWAIT` lock failures surface as
  retryable `Conflict` errors.

## Cache invalidation

`PgInvalidationBus` implements `kc_cache::InvalidationBus` with `LISTEN/NOTIFY` on the channel
`kc_cache_invalidation` of the store's database:

```rust
let bus = Arc::new(PgInvalidationBus::new(store.pool().clone()));
let cached = CachedStore::with_bus(store, CacheConfig::default(), bus);
tokio::spawn(cached.apply_invalidations());
```

- Publishing runs one `SELECT pg_notify(…), …` on a pool connection right after the commit,
  one notification per invalidated scope; the payload is JSON such as
  `{"scope":"realm","tenant":"…","realm":"…"}` (`all`, `tenants`, `tenant`, `realm`).
- A subscription holds one connection of the pool. A lost connection is re-established with
  exponential backoff (100 ms doubling to 30 s); every successful `LISTEN` - the first one
  included - yields a full flush, since notifications sent while nobody listened are gone.
  Unreadable payloads (another version, foreign senders) flush everything as well.
- The subscription ends when the pool is closed.

## Tests

`cargo test -p kc-storage-postgres` starts a `postgres:17-alpine` container per test (Docker
required). Set `KC_TEST_DATABASE_URL` to a superuser URL to use an existing server instead; each
test then gets its own database.
