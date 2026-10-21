# M2 — cache (`kc-cache`)

Keycloak caches realms, clients, roles, groups and users in Infinispan (`RealmCacheSession`,
`UserCacheSession`) with explicit, per-entity invalidation events. Here `CachedStore<S>` is a
decorator over any `Store`.

| Keycloak | keycloak-rs |
|----------|-------------|
| Infinispan local + distributed caches | `moka` in-process cache |
| Per-entity invalidation events, dependency tracking (e.g. role removal invalidating clients) | epoch per tenant and per realm, part of every cache key; a commit bumps the epochs of everything it wrote |
| Users cached by default | only configuration is cached; users, credentials, sessions-like data go to storage |
| Cluster invalidation via Infinispan | not yet (planned: `LISTEN/NOTIFY`); `time_to_live` bounds staleness |

How it stays correct:

- Cache keys contain the epochs current when the transaction **began**; a transaction older than
  the latest commit to a realm bypasses the cache for it, so it never stores data older than the
  epoch it is keyed under.
- A transaction that wrote to a realm reads that realm from storage (read-your-writes) and bumps
  its epoch on commit; rollbacks invalidate nothing.
- Contexts of other tenants never reach the cache; storage rejects them.
- Coarse invalidation is deliberate: configuration changes are rare, and a realm-wide bump
  cannot miss a cascade.

The decorator passes the full conformance suite on top of the memory backend.
