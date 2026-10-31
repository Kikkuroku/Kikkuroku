# M21 — several instances (performance and high availability)

Keycloak clusters its instances: Infinispan holds sessions, caches and work items, replicated
or distributed between the nodes (JGroups discovery), and multi-site setups add an external
Infinispan per site. keycloak-rs instances are stateless: everything durable lives in the
storage (PostgreSQL), every instance answers every request, and the instances only tell each
other which cached configuration is outdated. Scaling out is adding instances behind a load
balancer; there is no cluster membership, no session affinity and no data held by an
instance alone.

| Keycloak | keycloak-rs |
|----------|-------------|
| Infinispan `realms`, `users`, `authorization`, `keys` caches, invalidated through the `work` cache | `CachedStore` in each instance, invalidated over PostgreSQL `LISTEN/NOTIFY` ([m2-cache.md](m2-cache.md)); the default with the PostgreSQL storage |
| `sessions`, `clientSessions`, `offlineSessions`, `loginFailures`, `authenticationSessions`, `actionTokens` distributed caches (persistent sessions since 26 in the database) | rows in PostgreSQL, read and written in the request's transaction |
| Key rotation seen by each node through the `keys` cache | the key list is configuration: a rotation on one instance invalidates the realm everywhere, and each instance rebuilds its key ring from the new list |

## Instances and the storage

- Requests carry no affinity: logins, authorization codes, refresh tokens, DPoP and assertion
  replay checks (single-use entries), brute-force counters and sessions are all in the
  storage, so any instance continues what another started.
- Configuration is cached per instance and follows the bus; `cache.ttl_secs` (default 300)
  bounds how long an instance can serve outdated configuration when an invalidation is lost
  (see "Publishing after commit" in [m2-cache.md](m2-cache.md)).
- `cache.invalidation = "local"` with PostgreSQL is for exactly one instance.
