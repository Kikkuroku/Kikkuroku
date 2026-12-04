---
title: "M2 - cache (kc-cache)"
sidebar:
  label: "M2 - Cache"
  order: 2
---

Keycloak caches realms, clients, roles, groups and users in Infinispan (`RealmCacheSession`,
`UserCacheSession`) with explicit, per-entity invalidation events. Here `CachedStore<S>` is a
decorator over any `Store`.

| Keycloak | Kikkuroku |
|----------|-------------|
| Infinispan local + distributed caches | `moka` in-process cache |
| Per-entity invalidation events, dependency tracking (e.g. role removal invalidating clients) | epoch per tenant and per realm, kept with every cached value; a commit bumps the epochs of everything it wrote |
| Caches bounded by entry count (`cache-embedded-*-max-count`) | bounded by entries and by bytes: `max_entries` and `max_bytes` (256 MiB), an entry larger than `max_bytes / max_entries` counting as that many entries |
| Users cached by default | users with their role, group and organization memberships under `Users(t, r)`, below the realm; absences of revocations under `Revocations(t, r)`; credentials and sessions go to storage |
| Cluster invalidation via Infinispan (JGroups, `work` cache) | `InvalidationBus` port: PostgreSQL `LISTEN/NOTIFY` (`PgInvalidationBus`) or in-process `LocalBus`; `time_to_live` bounds the staleness of lost messages |
| `ClearRealmCacheResource` / `ClearUserCacheResource` | `Invalidation::All` on the bus flushes every instance (no admin endpoint yet) |

How it stays correct:

- Cache keys contain the epochs current when the transaction **began**; a transaction older than
  the latest commit to a realm bypasses the cache for it, so it never stores data older than the
  epoch it is keyed under.
- A transaction that wrote to a realm reads that realm from storage (read-your-writes) and bumps
  its epoch on commit; rollbacks invalidate nothing.
- Epochs are read **before** the storage snapshot is taken, so a snapshot always contains every
  commit the epochs reflect; reading them afterwards could key an old snapshot under a new
  epoch.
- Contexts of other tenants never reach the cache; storage rejects them.
- Absences are cached too: a lookup that found nothing stores that, under the same epochs, so
  repeated lookups of a missing client or user do not reach storage either.
- A lookup keeps one value, with the epochs it was read at; a read at other epochs misses it
  and the value it loads replaces it (never one read at later epochs). Writes therefore do
  not multiply what the cache holds: a realm administrator alternating writes and reads of a
  large value holds one copy of it, not one per write until the time to live.
- An entry's size is the length of its JSON form, measured when it is stored (a value that
  has no JSON form counts by the part written before it failed). The cache holds at most
  `max_entries` entries, an entry counting as one per `max_bytes / max_entries` bytes it
  holds, so together they hold about `max_bytes`; an entry larger than `max_bytes` is not
  kept.
- Coarse invalidation is deliberate: configuration changes are rare, and a realm-wide bump
  cannot miss a cascade.

The decorator passes the full conformance suite on top of the memory backend.

## Several instances

Instances that share one storage tell each other which scopes a commit outdated:

- `Invalidation` names a scope: `All`, `Tenants` (tenant lookups), `Tenant(t)` (realm list and
  realms by name), `Realm(t, r)` (everything configured in a realm), `Users(t, r)` (the realm's
  users and their memberships; a realm bump outdates them too), `Revocations(t, r)` (tokens
  known not to be revoked). Scopes nest: a key carries the epochs of `All`, then `Tenant(t)`,
  then its own, so bumping an outer scope outdates everything below it. Creating, updating or
  deleting a realm bumps `Tenant(t)` besides the realm (the realm list and the lookup by name
  change), which outdates the cached configuration and users of every realm of the tenant.
  After a commit,
  `CachedStore` bumps the epochs of its dirty scopes locally (read-your-writes) and publishes
  the same scopes on the bus; transactions that wrote nothing cached publish nothing.
- `CachedStore::apply_invalidations` subscribes and bumps the epochs of every scope it hears
  of, including the instance's own (one redundant bump, no echo filtering). `All` moves an
  outermost epoch that every key starts with and clears the entries, so nothing cached before
  stays reachable, also not for transactions already running.
- Every subscription starts with `All`, and the bus repeats it whenever messages may have been
  lost: after each PostgreSQL reconnect (100 ms doubling up to 30 s), for unreadable payloads
  (e.g. during a rolling upgrade with a new format) and for `LocalBus` subscribers that fell
  behind. Entries cached while the listener was down are therefore dropped once it is back.
- While the instance does not hear the bus, reads bypass the cache (`Coherence::Bypassed`):
  from the start of `apply_invalidations` until the first `All`, from a `BusNotice::Lost`
  (the PostgreSQL listener lost its connection or went silent) until the `All` after the
  reconnect, and for good once the subscription ended. The instance keeps answering, from the
  storage, instead of serving entries another instance may have changed; the bypass shows in
  the health report. An instance that never applies invalidations keeps using its cache, bound
  by the time to live.
- Server: `[cache] invalidation = "local" | "postgres"` (`KC_CACHE__INVALIDATION`), by
  default the storage's own: `postgres` with the PostgreSQL storage, which several instances
  share, `local` with the memory storage, which serves one process. `postgres` needs the
  PostgreSQL storage and runs the subscription as a background task until shutdown; `local`
  with PostgreSQL is for a single instance and says so at startup.

### Publishing after commit, not inside the transaction

`NOTIFY` inside the writing transaction would be delivered exactly when the commit succeeds.
It is sent right after the commit instead, on a pool connection, because:

- the storage contract stays unchanged: a transactional notification needs a way to hand the
  message to the backend's transaction (a new `TenantTransaction`/`SystemTransaction` method
  implemented by every backend and the testkit), while `CachedStore` works over any `Store`;
- the bus stays independent of the storage: Redis or NATS (decision 15) can never join a
  PostgreSQL transaction, so every bus would need the after-commit path anyway;
- PostgreSQL serializes the commits of notifying transactions on a global lock; after commit
  that lock covers a tiny autocommit statement, not the configuration write itself.

What can go wrong between `COMMIT` and `NOTIFY`, and what covers it:

- **The database refuses the notification** (unreachable for a moment): the instance keeps
  the scopes it could not publish and sends them with its next publication, at the latest a
  second later (`redeliver`); more than 1024 pending scopes collapse into `All`.
- **The process dies**: its pending scopes die with it. Every instance announces `All` when it
  starts, so a restarted instance flushes the others; an instance that never comes back leaves
  the others to `time_to_live`.
- **`time_to_live`** bounds what remains: 5 minutes for configuration (`cache.ttl_secs`),
  30 seconds for users, their memberships and revocations (`cache.user_ttl_secs`), where a
  stale entry would let a disabled user or a revoked token through.

Delivery is asynchronous in both designs: another instance may answer from its cache for the
few milliseconds until the notification arrives.

A listener connection that goes silent without breaking (a network partition, a frozen server,
no TCP reset) is noticed through heartbeats: every subscription sends one on the channel every
10 seconds, and a listener that heard nothing for 35 seconds is dropped, replaced and the cache
flushed (`Liveness`). The listener holds a connection of its own, opened with the store's
connection options, outside the store's pool.

Caches outside `kc-cache` that hold what the storage holds follow the bus through it: a key
ring (`CachedKeys`) or an LDAP connection is rebuilt when the key list, or the provider's
connection settings, read through the cache differ from what it was built from. A key rotated on one
instance therefore signs and verifies on every other once the invalidation arrived (tested
with two instances, and without the bus, where the other keeps its keys). JWK Sets fetched
from clients and providers are their documents, not ours: they expire after their TTL and are
fetched again when a token names an unknown key.
