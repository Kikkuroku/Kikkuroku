---
title: "M21 - several instances (performance and high availability)"
sidebar:
  label: "M21 - Several instances"
  order: 21
---

Keycloak clusters its instances: Infinispan holds sessions, caches and work items, replicated
or distributed between the nodes (JGroups discovery), and multi-site setups add an external
Infinispan per site. Kikkuroku instances are stateless: everything durable lives in the
storage (PostgreSQL), every instance answers every request, and the instances only tell each
other which cached data (configuration, users, revocations) is outdated. Scaling out is adding instances behind a load
balancer; there is no cluster membership, no session affinity and no data held by an
instance alone.

| Keycloak | Kikkuroku |
|----------|-------------|
| Infinispan `realms`, `users`, `authorization`, `keys` caches, invalidated through the `work` cache | `CachedStore` in each instance, invalidated over PostgreSQL `LISTEN/NOTIFY` ([m2-cache.md](m2-cache.md)); the default with the PostgreSQL storage |
| `sessions`, `clientSessions`, `offlineSessions`, `loginFailures`, `authenticationSessions`, `actionTokens` distributed caches (persistent sessions since 26 in the database) | rows in PostgreSQL, read and written in the request's transaction |
| Key rotation seen by each node through the `keys` cache | the key list is configuration: a rotation on one instance invalidates the realm everywhere, and each instance rebuilds its key ring from the new list |

## Instances and the storage

- Requests carry no affinity: logins, authorization codes, refresh tokens, DPoP and assertion
  replay checks (single-use entries), brute-force counters and sessions are all in the
  storage, so any instance continues what another started.
- Configuration and users are cached per instance and follow the bus; invalidations the bus
  refused are sent again, a starting instance flushes the others, and `cache.ttl_secs`
  (default 300) and `cache.user_ttl_secs` (default 30) bound how long an instance can serve
  outdated configuration or users when an invalidation is lost (see "Publishing after commit"
  in [m2-cache.md](m2-cache.md)).
- `cache.invalidation = "local"` with PostgreSQL is for exactly one instance.
- The operator's theme directory is per instance, not in the storage: every instance reads its
  own copy (mount the same ConfigMaps), and a changed file reaches each within
  `theme.reload_interval_secs` of its arrival there. Pages name assets by digest, and a digest an
  instance does not hold gets its current file with `no-cache`, so instances showing different
  versions for a moment break no page (m7-browser-login.md).

## Periodic jobs

Keycloak runs scheduled tasks through its cluster: `ClusterProvider.executeIfNotExecuted`
takes a lock entry in the `work` cache. Here each job picks the coordination its work needs,
and every instance starts every job:

| Job | Instances that run it | How |
|-----|----------------------|-----|
| Bootstrap and startup import | one at a time, once per start | the `startup` lease, held while the work runs (below) |
| Purge of expired sessions, codes, revocations, initial access tokens, invitations, old events and lockout records | one at a time | a job lease (below) |
| E-mail and event outboxes | all | each instance claims a batch of entries before delivering them; concurrent instances take different batches (below), so an entry goes out once |
| User federation syncs | one per provider and period | a single-use entry per provider and mode that lives for the period |
| Cache invalidations, metric upkeep | each its own | local work |

A job lease (`JobLease`, `SystemTransaction::job_leases`) names its holder, a random
`InstanceId` each server start logs, and an expiry. Every round the holder renews it for
three rounds and runs; the other instances find it held and skip the round. An instance that
shuts down releases the lease after its round in progress, so another takes over at its next
round; one that stops without releasing it is replaced once the lease expired, after at most
three rounds. While a round runs the holder renews the lease every interval, so a round longer
than three rounds still runs on one instance. A round stops when its lease is lost: when a
renewal finds another instance holding it, or when no renewal succeeded for as long as a lease
lasts (the storage was out of reach, so another instance may have taken it). The round is
dropped where it waits, which rolls back what it has not committed; what it committed stays,
and the next holder's round goes on from there. The startup lease (below) is renewed the same
way but its work is not stopped. Leases are taken and renewed at the storage's
time (`SystemTransaction::clock`), not the instance's, so instances whose clocks differ agree
on when one expired.

A purge round goes through the tenants one after another and, per tenant, removes each kind of
expired entry (revocations, initial access tokens, sessions, single-use entries, authentication
sessions, invitations, and per realm old events and lockout records) in transactions of its
own. A kind or a tenant that fails is logged and counted, and the round goes on: it keeps
neither the tenant's other kinds nor the tenants after it from being purged. The round then
counts as failed (`kc_purge_runs_total{outcome="failure"}`), with what it removed still counted.

Expired entries are removed in batches of at most 1000 rows of a kind (`PURGE_BATCH`), each
batch in a transaction of its own, so no statement and no lock lasts longer because a backlog
is large; Keycloak removes expired rows in one statement per table. Every `purge` of the
storage contract takes the limit and removes at most that many, in no order. On PostgreSQL a
batch is `DELETE ... WHERE ctid IN (SELECT ctid ... LIMIT n)`: the tables have composite keys,
and the row's place names it within the statement. A kind is purged batch after batch until a
batch comes back short. Three things end it sooner:

- **The lease.** Between batches the job renews its lease at the storage's time. When another
  instance holds it, or the storage cannot be asked, the round stops there and the next round,
  of whoever holds the lease then, goes on with what is left.
- **The round's share.** A kind of one tenant gets at most 100 batches a round (100,000 rows);
  the rest waits for the next round, so a backlog that grows as fast as it is removed does not
  keep the round from the tenants after it.
- **A failure,** as above.

Batches of a round that stopped or failed stay removed: each was committed on its own.

The bootstrap (system tenant, `master` realm, initial administrator) and the startup import run
before an instance serves, and `kc-server import` bootstraps too. Instances starting together,
as a new release with several replicas does, would create the same tenant, realms and users in
concurrent transactions; all but one commit would fail as conflicts and stop their instances.
Each start therefore waits until it holds the `startup` lease, trying every 5 seconds, and
renews it every 5 seconds while it bootstraps and imports. It releases the lease when done, and
the next instance then finds the tenant and realms and skips or converges them. An instance that
stops while holding the lease is replaced once it expired, after 15 seconds. Keycloak does the
same under its database lock (`DBLockProvider.Namespace.KEYCLOAK_BOOT`, a row of
`DATABASECHANGELOGLOCK`): it creates the master realm, imports `--import-realm` and creates the
temporary admin in one transaction while holding it.

An outbox round claims a batch in one transaction: it finds the due entries, updates each with
its attempt and next retry, and commits before delivering. On PostgreSQL the due entries are
read `FOR UPDATE SKIP LOCKED`, so an instance claiming at the same time skips the batch another
holds and takes the next one, and outboxes drain faster with every instance. A claim whose
snapshot predates another instance's committed claim of the same entries fails as a conflict
(a serialization failure under `REPEATABLE READ`); the round claims again, up to three times,
and leaves the entries to the other instances when it keeps losing. Keycloak has no outbox:
it sends e-mails and events synchronously in the request.

Leases are rows in the storage, not PostgreSQL advisory locks: an advisory lock lives on one
connection, which the pool would have to keep out of rotation for the job's lifetime, and
transaction-mode connection poolers (PgBouncer) do not keep session state at all. A row works
with any backend, is covered by the storage contract and is visible in the database.

## Database outages

Keycloak relies on its JDBC pool (Agroal) and Infinispan here. In Kikkuroku every layer
answers a database that cannot do the work now the same way: the work fails as `ErrorKind::Unavailable`, which is retryable, and nothing in
the instance needs a restart afterwards.

| The database | What the instance does |
|--------------|------------------------|
| cannot be reached at startup (starting, DNS not there yet) | tries again after 1 s, doubling up to 30 s, until `storage.pool.startup_timeout_secs` (default 300) passed; a wrong password, a missing database or an invalid URL stop startup at once |
| drops connections (restart, failover, `pg_terminate_backend`) | the transaction on a dropped connection fails as `Unavailable`; the pool tests connections before handing them out, so the next transaction gets a new one |
| fails over while its address still leads to a standby (a cached DNS answer, as after an Aurora or RDS failover, or a replica's address configured by mistake) | a new connection that leads to a standby (`pg_is_in_recovery()`) is closed, and the pool connects again, for at most `acquire_timeout_secs`, until the address leads to the primary; until then work fails as `Unavailable` and readiness fails, rather than reads going on while every write fails. A server cannot turn from primary into standby without a restart, which ends its connections, so connections are checked when they open only |
| refuses writes as the primary (`default_transaction_read_only`, a managed service whose disk is full: `25006`) | the write fails as `Unavailable`, reads go on; connecting again would reach the same server, so connections stay. They live at most `max_lifetime_secs` (default 1800) |
| runs out of connections or resources, or a statement passes `statement_timeout` | `Unavailable` |
| does not answer (partition, frozen) | a request waits for a connection at most `acquire_timeout_secs` (default 5), then fails as `Unavailable`, once: the steps before its handler (the tenant's rate, the realm's TLS requirement, an alias's redirect) answer `503` at the first such failure instead of passing the request on to wait again (`storage_outage` test, stopped and frozen, with sealed secrets, without a cache and with one that still serves the tenant and the realm, so that verifying the bearer token is the first read that fails); the invalidation listener sends a heartbeat every 2 s and notices a silence of 6 s, so a cache serves what another instance changed for at most that long; reads bypass the cache until it reconnects and flushes it. The listener's connection is named `kikkuroku-invalidations` in `pg_stat_activity` (the pool's `application_name` followed by `-invalidations`) |

Every API answers `Unavailable` with `503` and `Retry-After: 5` (`1` after a conflict):
`temporarily_unavailable` on the protocol endpoints, `unavailable` problem details on the
admin and account APIs. Readiness (`/health/ready`) checks the storage, so a load balancer
takes the instance out while the database is gone; liveness does not, so the orchestrator
does not restart instances that cannot help it. Jobs log a failed round and try again at the
next one; a job lease is not taken while the database is gone.

Each session runs under server-side limits (`storage.pool`): `statement_timeout_secs` (60),
`lock_timeout_secs` (10, a lock wait beyond it is a retryable conflict) and
`idle_in_transaction_timeout_secs` (60, ends a session whose transaction waits between
statements, releasing its locks). Server-side TCP keepalives let the database end the sessions
of an instance that vanished.

Requests are not retried by the server: a unit of work may have called other systems (an
identity provider, a directory, a mail server) before the storage failed, and a commit that
failed with its connection may have been applied, so retrying belongs to the client, which
`Retry-After` tells when. Single-use protections (authorization codes, refresh token rotation,
DPoP and assertion replay checks) make such a retry fail instead of acting twice.

The invalidation listener needs a session-level connection: through PgBouncer, use session
pooling for it, or point the instances at PostgreSQL directly.

## Client addresses behind proxies

| Keycloak | Kikkuroku |
|----------|-------------|
| `proxy-headers=forwarded\|xforwarded`, `proxy-trusted-addresses` (IPs and CIDRs) | `http.proxies.header = "x_forwarded_for" \| "forwarded"` (default `x_forwarded_for`, what load balancers and ingress controllers send) and `http.proxies.trusted` (CIDR networks, e.g. `["10.0.0.0/8"]`); `KC_HTTP__PROXIES__TRUSTED='["10.0.0.0/8"]'` |
| `X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Forwarded-Port` shaping the request URL | not read: issuers come from `http.public_url` and the tenant's domains, and the proxy passes the `Host` header on unchanged (the default of nginx, HAProxy, Envoy, cloud load balancers) |
| `X509ClientCertificateLookup` trusting its own header source | the same `http.proxies.trusted` decides whether certificate headers are believed |

A request's client is resolved once, before any handler, and every place that records an address
reads it: sessions, login and admin events, brute-force protection, the account API's session
list. The client is the TCP peer unless the peer is a trusted proxy. Then the forwarding header,
all its fields as one list, is read from the right, the end each proxy appends to: the first hop
that is no trusted proxy is the client. What a client writes into the header itself sits left
of that hop and is not read, so a client claims no other address. When that hop is no
address (`unknown`, an obfuscated `Forwarded` identifier, garbage), the client is unknown, not the
proxy: counting every client of a proxy as one would let one of them lock the others
out through brute-force protection. Every hop a trusted proxy makes the leftmost hop the client;
no header leaves the proxy itself; more than 32 trusted hops leave the client unknown. Ports and
quoted, bracketed IPv6 addresses (`for="[2001:db8::7]:4711"`) are read.

The request's scheme, which a realm's `tls` setting is checked against, comes from the same
header style: `Forwarded`'s `proto` parameters or `X-Forwarded-Proto`. It is `https` only when
every scheme named is. In a `Forwarded` header the last hop, the one the nearest trusted proxy
appended, must name its scheme (M22): a `proto=https` on an earlier hop may be the client's
own, so a proxy that appends `for=...` without `proto` forwards plain HTTP as far as the
server can tell, and realms requiring TLS refuse such requests until the proxy adds
`;proto=$scheme`. `X-Forwarded-Proto` has no hops to tell apart: the proxy must set it, not
append to it or pass a client's value on. When the storage cannot tell a realm's `tls` setting
the request fails instead of passing unchecked.

## Health and probes

Keycloak's `/health/ready` (Quarkus SmallRye Health) pings the database on every probe. Here a
background monitor (`health.interval_secs`, default 5 s) runs every check, each within 5 s, and
publishes one report; the probes only read it, so a crowd of kubelets and load balancers never
reaches the database and a slow database never makes a probe time out. The checks of a round run
at once, the clock's included, so a round takes 5 s at most even when every dependency hangs:
liveness fails only when no round ended for three intervals and 5 s, never because the
database is gone.

Every check reports `UP`, `DEGRADED` or `DOWN` and whether it gates readiness. Only faults of this
instance gate readiness, because the load balancer can route around them:

- **storage**: the instance reaches the storage;
- **serving**: the instance is not draining; read on every probe, so `SIGTERM` takes the instance
  out of rotation at once rather than at the next round;
- **extension checks** (`with_health_check`);
- **clock**: the instance's clock against the storage's (`SystemTransaction::clock`: PostgreSQL's
  `clock_timestamp()`, the process clock for the memory store), compared with the midpoint of
  two local readings; a skew beyond `health.max_clock_skew_millis` (default 2000) is `DOWN`,
  since the other instances would reject the tokens it issues and it would take or keep job
  leases at the wrong times.

A problem of one tenant never gates readiness: it would take every instance out of the load
balancer at once. Report-only checks are `DEGRADED` and leave the instance in rotation:

- **cache**: reads bypass the cache because invalidations are not heard (the cache stays correct
  but every read goes to the storage);
- **storage-pool**: at least `health.pool_saturation_percent` (default 90) of the connections are
  in use;
- **job:<name>**: a background job (purge, outbox, event outbox, federation sync, invalidations)
  ended while the instance is not shutting down;
- **event-outbox**: the oldest event waited longer than `health.outbox_lag_secs` (default 300) at
  the end of this instance's last delivery round, or no round ended for three intervals of
  `jobs.events.interval_secs` (sinks that hang, a job stuck in a round). Every instance delivers,
  so each reports what it sees;
- **components** (with WebAssembly components only): since the last round, calls found every
  slot of the operator's or the realms' runtime taken, or at least
  `health.component_failure_percent` (default 50) of the calls of the operator's components
  failed; failures of realms' components never count (m24-wasm-extensions.md).

| Endpoint | `503` when |
|---|---|
| `/health/live` | the monitor stopped reporting for 3 intervals and a timeout; never because of a dependency, so an outage causes no restart storm |
| `/health/started` | never: answering means the instance started |
| `/health/ready` | a gating check is `DOWN`, the instance drains, or the monitor has not reported yet |
| `/health` | as `/health/ready`, with the whole report |

The management port says why a check fails; with `management.health_on_public_port` the public
port answers the statuses and check names only.

After every round an instance also stores its report in the storage (`instance_reports`,
migration `0039`): its id, version, start, the time of the report and every check with its
status and reason. Operators read them all through the admin API, `GET
/t/system/admin/v1/cluster` (`view-tenants`): every instance that reported in the last 5 minutes,
with the periodic jobs whose lease it holds. A load balancer shows one instance at a time and a
browser cannot reach the management ports, so this is where an admin UI shows the cluster,
mixed versions during a rolling upgrade, and an instance whose cache stopped hearing
invalidations. Reports of instances silent for an hour are deleted. Keycloak has no such view.

## Instances that stop

Keycloak keeps logins in progress only in memory, in its distributed `authenticationSessions`
cache with at least two owners (`CacheConfigurator.ensureMinimumOwners`), and routes a browser to
the owner node through the `AUTH_SESSION_ID` cookie (sticky sessions); a login is lost when both
owners fail or the whole cluster restarts. Here an instance keeps nothing a login needs: the
authentication session, the browser binding, user and SSO sessions, codes and refresh tokens are
in the storage, and caches only hold what the storage has. No stickiness is needed: every step
of a login may land on another instance. The browser's own cookie, `KC_BINDING` (m7), binds it
to its login; it is not a routing hint, and a load balancer may keep it sticky or not.

- **Stopped gracefully** (`SIGTERM`: rolling update, scale-in, node drain): the instance fails
  readiness for `shutdown.delay_secs` while it still serves, then finishes the requests in
  flight. Rolling updates and rollbacks under constant traffic answered every request (see
  "Deployment").
- **Killed** (crash, `SIGKILL`, node loss): the requests in flight on it fail at the transport
  level, which load balancers retry for idempotent requests; everything else continues on the
  other instances. `tests/integration/failover.rs` runs every step of a login on another
  instance, each with its own cache over one storage, the previous one dropped: the login page,
  the answer, the code exchange, single sign-on and a refresh.
- **Lost responses:** when an instance committed a request but died before answering, the
  browser or client repeats it elsewhere. A repeated login answer shows the sign-in page again
  (the authentication session ended with the code), and signing in there completes the login; a
  repeated code exchange is refused with `invalid_grant`, since a code is used once, and the
  client starts a new authorization.

## Several sites

Keycloak has two multi-site designs, both active-active over a synchronously replicated database
that holds users, realms and sessions (the tested setup: Aurora PostgreSQL with a writer in one
availability zone and a synchronous reader in another), with a load balancer in front of both
sites that asks `/lb-check` whether a site is available:

- **Multi-cluster (v1):** each site also runs an external Infinispan cluster holding sessions,
  authentication sessions, login failures and action tokens, replicated to the other site (of
  them only sessions are also in the database), and carrying invalidations. A fencing function
  takes a site offline when that replication breaks, and bringing it back needs manual steps
  (taking the site online again, synchronizing the caches).
- **Multi-cluster v2:** no external Infinispan. Cache invalidations go to the other clusters
  through an outbox table each cluster polls every 100 ms, and a request that changed realm data
  waits up to five polling intervals for the other clusters to consume the message. A cluster
  that lost its database connection clears its caches, and cached realm data expires after an
  hour. It requires a commit latency below 10 ms (5 ms suggested) and clocks within 10 s.

Kikkuroku instances keep nothing a site would have to replicate, so several sites are one
deployment spread over them: instances in every site, behind a load balancer that routes by
their readiness, and one PostgreSQL primary with a synchronous standby in another site.

- **One address for the primary.** Every instance connects to the primary through an address
  the failover manager moves: Patroni behind HAProxy or with a DNS callback, the `-rw` service of
  CloudNativePG, the writer endpoint of Aurora or RDS. `sqlx` takes one host (no
  `target_session_attrs`); connections that land on a standby are refused (see "Database
  outages"), so a stale answer delays the instance instead of splitting reads from writes.
- **Invalidation across sites:** `LISTEN/NOTIFY` on the primary reaches the listeners of every
  site after the commit, in one round trip; nothing polls and no request waits for other sites.
  Lost notifications are covered as within one site ([m2-cache.md](m2-cache.md#several-instances)):
  pending scopes are sent again, reads bypass the cache while the listener is not connected, a
  listener that reconnects (also to a new primary) flushes its cache, and the time to live
  bounds the rest.
- **Latency.** Each statement is a round trip to the primary, so the instances of the site
  without the primary pay the inter-site round trip for each. Requests answered from the cache
  (client credentials, introspection, UMA decisions) send none; a refresh sends 9 and a login
  request 16 (see "Session storage"), so 1 ms between the sites adds about 9 ms to a refresh. As
  for Keycloak, the commit latency with the synchronous standby has to stay low (under 10 ms).
- **Clocks** in sync (NTP), as for job leases within a site.

| Failure | What happens | Data lost |
|---------|--------------|-----------|
| an instance | the load balancer stops sending it requests once readiness fails; the instances of both sites continue its logins, sessions and tokens (see "Instances that stop") | none |
| the primary | the failover manager promotes the synchronous standby. Transactions on the dropped connections fail as `Unavailable` (`503`, `Retry-After`); new connections are refused while the address still leads to a standby, and the pool reaches the new primary once the address moves; the listeners reconnect and flush their caches. Tested with a streaming standby behind an address that leads to it after the failover (`kc-storage-postgres/tests/outages/standby.rs`) | none: commits waited for the standby |
| a site | the load balancer sends every request to the other site's instances; job leases held there expire, and an instance of the other site takes over within three rounds | none |
| the link between the sites | instances that cannot reach the primary fail readiness and their work fails as `Unavailable`, so the load balancer routes to the site that can. Which side keeps the primary is the failover manager's decision (a quorum, Patroni's distributed configuration store) | none, see below |

PostgreSQL ends a commit's wait for its synchronous standby when the statement times out, and
then reports the commit as done, with a warning, although only the primary has it; a failover
loses that commit. A primary cut off from its standby therefore must be demoted before
`storage.pool.statement_timeout_secs` (60 by default) passes: keep that timeout above the time the
failover manager needs to demote an isolated primary (Patroni: `ttl`, 30 s by default), whose
shutdown ends the waiting sessions with an error instead.

As in Keycloak, not supported:

- **Two writable databases** (multi-primary, bidirectional logical replication): single-use
  entries, refresh token rotation and lockouts rely on one primary deciding who was first.
- **Asynchronous replication between sites:** a failover would lose acknowledged writes, so a
  used code or a rotated refresh token would be accepted again and an ended session would come
  back.
- **Reading from replicas:** a request reads its own writes and checks single-use entries in the
  primary's snapshot; the cache keeps most reads off the database instead.

Keycloak's cross-site operations (taking a site offline in Infinispan, synchronizing the caches
when it returns) have no counterpart: a site comes back by starting its instances. Request rates
are per instance (decision 19), so a tenant's rate adds up over the instances of every site.

## Connections of the listeners

Keycloak leaves connections to Quarkus (its `quarkus.http` idle timeout and limits). The
server used to serve with no bound at all, so a client could
hold any number of connections open by sending a request head or body a byte at a time. Both
listeners, the public and the management one, now accept connections themselves
(`kc_server::listener::serve`, HTTP/1.1 as before) within `connections` (M22):

| Setting | Default | Meaning |
|---------|---------|---------|
| `connections.header_timeout_secs` | 30 | how long a connection may take to send a request's head, and how long it may idle before its first request and between two; then it is closed |
| `connections.body_timeout_secs` | 30 | how long a request's body may pause between two chunks; then reading it fails and the request is answered `400` |
| `connections.max` | 10000 | connections open at once on each listener; further ones wait in the listen queue until one closes |

- The header timeout is also the keep-alive idle timeout, so keep it above the idle timeout of
  the proxy in front (or lower the proxy's): a proxy that reuses a connection the server just
  closed sees a reset.
- Keep `connections.max` below the process's limit of open files, which also covers the
  database pool and outgoing requests.
- There is no deadline for a whole request, on purpose: imports and other long admin requests
  may take as long as they need, and a client that reads its answer slowly is not cut off
  either. Capping connections per client address is left to the proxy.
- Stopping is unchanged: on shutdown a listener stops accepting, closes idle connections and
  finishes the requests in flight within `shutdown.timeout_secs`.

## Request rates per tenant

Keycloak has no rate limits of its own: brute force detection locks users out, and
`http-max-queued-requests` refuses requests (503) once the server's queue is full, for every
realm alike. Here each tenant has its own budget, so one tenant's traffic does not use up the
others'.

- **Classes:** `realm` (protocol endpoints, logins, the account API of its realms) and `admin`
  (its admin API), each a rate with a burst: up to `burst` requests at once, refilled at
  `per_second`.
- **Where the limit comes from:** the tenant's own `limits`, which operators set through the
  admin API (`PUT /admin/v1/tenants/{tenant}`: `{"realmRequests": {"perSecond": 50,
  "burst": 100}}`, or `"unlimited"`), else the server's `limits.realm_requests` and
  `limits.admin_requests`, else none. A tenant's admins cannot change their own limits.
- **One address gets a part of the realm rate (M22).** Nothing has authenticated a caller
  when a realm request is counted, so one client sending cheap requests (an unknown realm, a
  method the path does not serve) could keep the tenant's bucket empty and lock out its
  logins, tokens and account API. A realm request is therefore first taken from the bucket of
  its client address (the /64 network of an IPv6 address) and only then from the tenant's; a
  request refused for its address uses up nothing of the tenant's rate.
  `limits.realm_requests_per_address` (`realmRequestsPerAddress` on a tenant) sets the rate of
  one address, `"unlimited"` turns the check off, and unset it is half of `realm_requests`
  (at least one request per second with a burst of one). `realm_requests` keeps its meaning:
  what all callers of the tenant share on an instance. Clients behind one address (a NAT, a
  backend calling introspection, a proxy missing from `http.proxies.trusted`) share one
  bucket: raise the limit, or set it to `"unlimited"`, where one address legitimately sends
  more than half of the traffic. An attacker with many addresses still needs as many as it
  takes to fill the tenant's rate.
- **Changes apply at once:** the limits are part of the stored tenant; an update reaches every
  instance through the cache's invalidations and applies with the tenant's next request, without
  a restart. The server's defaults change with the configuration (a rolling update).
- **Per instance** (decision 19): each instance keeps its own buckets (GCRA, one atomic value per
  tenant and class, dropped after ten idle minutes), so a tenant gets up to the rate times the
  number of instances behind the load balancer; set the per-instance share. No shared state is
  touched per request. Brute force protection, shared in the storage, stays what protects
  accounts.
- **Refused requests** get `429 Too Many Requests` with `Retry-After` (whole seconds until the
  bucket admits one again) and `{"error": "temporarily_unavailable"}`; requests for unknown
  tenants pass on and are answered as such. `kc_requests_limited_total{class}` counts refusals.
- **Admin requests count once answered,** so anonymous traffic cannot keep a tenant's admins
  out: a request goes on while the tenant's `admin` bucket has room and is then taken from it,
  unless its caller was not authenticated. The admin API says so itself (it sets the
  `AuthenticationMark` the rate layer put into the request) once the bearer token verified,
  whatever the request is then answered with; the status is not looked at, since a `405`, a
  `404` for a malformed realm name or a CORS preflight need no token (M22). Requests nobody
  authenticated are counted per client address (the /64 network of an IPv6 address) at the same
  rate instead, and beyond it their answer becomes a `429`. An address never holds up an
  authenticated request, since many clients may share one (a proxy not configured as trusted).
  The bearer token is read before the path's realm name is parsed, so a request without a
  token is `401` whatever its path.
  Requests answered at once may pass the rate by the few that run together.

## Quotas per tenant

Keycloak has no quotas; its `Max Clients` registration policy caps only the clients of one realm
that dynamic registration may create. Here operators cap what a whole tenant holds.

- **What counts:** realms; clients across the tenant's realms, the realms' built-in clients
  included; users across its realms, service accounts not counted; installed components
  (`extensions`) and the bytes of stored component modules (`extension_module_bytes`) across
  its realms (m24-wasm-extensions.md).
- **Where the quota comes from:** the tenant's own `limits` (`{"realms": 5, "clients": 200,
  "users": 10000}`, each also `"unlimited"`), else the server's `limits.realms`,
  `limits.clients` and `limits.users` (`KC_LIMITS__USERS=10000`), else none. Like the request
  rates, a change applies with the tenant's next request on every instance.
- **Checked wherever something is created:**
  - admin API: creating a realm, a client, a user or a component installation, or uploading a
    module the realm does not store yet, answers `409` with the code `error-quota-reached`;
  - imports: a new realm counts against the realm quota, and the clients and users an import
    would create count before anything is written, on dry runs too. Imports of whole tenants and
    the command line's imports use the tenant's limits and the server's defaults;
  - dynamic client registration: `403` with `insufficient_scope`, the answer of the realm's
    registration policies;
  - self-registration: the form reports `registrationNotAllowed` on the username;
  - first broker login: an error page with `registrationNotAllowed`; each answer to it checks
    again, so a raised quota lets the user through.
- **Not refused:** service accounts of new clients; the built-in clients of a new realm (creating
  a realm checks only the realm quota, so they can take the client count past its quota, after
  which new clients are refused); users a federation imports from its directory, which decides
  who exists; provisioning a tenant with its admin realm and first administrator.
- **Counted in turn:** the creating transaction guards the quota before counting
  (`TenantTransaction::guard`, a row of `transaction_guards` it updates). A tenant's creations
  under one quota thus commit one at a time, on every instance: a concurrent one fails with a
  retryable conflict (409 in the admin API, 503 with `Retry-After` in registrations) instead of
  passing the quota, and its retry counts what the first created. Kinds without a quota are not
  guarded. Lowering a quota below what a tenant holds deletes nothing; it refuses new creations.
- **Moves in turn:** giving a group or a component another parent guards the realm's tree the
  same way (`GuardKey::GroupTree`, `GuardKey::ComponentTree`), on every instance: of two
  concurrent moves in one realm the second fails with a retryable conflict (409 in the admin
  API) instead of closing a parent cycle with the first. PostgreSQL checks the cycle in the
  mover's snapshot, which alone does not see the other move. Renames, moves to the top level and
  creations are not guarded.

## Upgrades without downtime

Keycloak upgrades stop the cluster (or need a blue-green setup) because a new version's
database changes and caches do not run side by side with the old one. Here a rolling update
runs two releases at once: the old instances keep serving while new ones start.

- **Expand and contract.** A release's migrations leave the schema usable by the previous
  release: they add tables, nullable columns or columns with defaults, indexes and functions.
  Dropping, renaming or reshaping what the previous release uses waits for a later release, in a
  migration named `*_contract.sql`. `tests/migrations/policy.rs` refuses breaking statements in
  any other migration from `0029` on. Stored JSON (settings, notes, sessions) follows the same
  rule: a release reads what the previous one wrote. An index on a large table is built with
  `CREATE INDEX CONCURRENTLY` in a migration of its own that starts with `-- no-transaction`;
  a plain `CREATE INDEX` blocks writes to the table while it builds.
- **Older builds tolerate newer migrations.** An old instance restarted mid-update starts on the
  schema the new release expanded; `sqlx` refused that before.
- **One migrator at a time.** Migrations run under `sqlx`'s advisory lock; instances starting at
  once wait for each other.
- **`storage.migrations`:** `apply` (default) migrates at startup; `verify` changes nothing and
  waits, as for an unreachable database (up to `storage.pool.startup_timeout_secs`), until every
  migration of the build is applied (`kc-server migrate` ran); a migration applied with other
  contents stops it at once. `kc-server migrate` applies the migrations and exits; it needs the
  database URL only, not the cache or the key encryption keys.

Kubernetes: a Job runs `kc-server migrate` with the new image, applied together with the
Deployment; its pods run with `storage.migrations = "verify"`, wait for the Job, and roll one at
a time (`maxUnavailable: 0`). Readiness admits a new pod once its storage answers; an old pod that
receives `SIGTERM` fails readiness for `shutdown.delay_secs` while it still serves, so the load
balancer stops sending it requests, then finishes those in flight within `shutdown.timeout_secs`.

VMs: run `kc-server migrate` once with the new binary, then replace the instances behind the load
balancer one at a time with the same draining on `SIGTERM` (systemd's `KillSignal=SIGTERM`, a
`TimeoutStopSec` above both settings).

## Deployment

Keycloak ships a Quarkus distribution (`kc.sh build` bakes build options into the image) and an
operator; its instances form an Infinispan cluster that needs discovery (JGroups `DNS_PING` over
a headless service, or `JDBC_PING`) and, across sites, external Infinispan. Instances here share
nothing but the database, so a plain Deployment or a group of VMs behind a load balancer is the
whole setup; there is no build step, no discovery and no operator. `deploy/README.md` is the
operator's guide.

- **Image** (`deploy/docker/Dockerfile`): `kc-server` as a static binary (musl, mimalloc as
  allocator) on `gcr.io/distroless/static-debian13:nonroot`: no libc, no shell or package
  manager, CA certificates and time zones only; user 65532, entry point `kc-server` with
  `serve`. Ports 8080 (public) and 9000 (management: health, metrics). Built for `linux/amd64`
  and `linux/arm64` by cross-compiling on the build platform with zig as C compiler and linker,
  with `cargo auditable` embedding the dependency list in the binary, so `--sbom=true`
  (BuildKit's SPDX scanner) lists the crates and scanners find vulnerable crates in the image.
  Base images and zig are pinned by digest and checksum. The server writes nothing to disk, so
  the root file system is read-only.
- **Kubernetes** (`deploy/helm/kikkuroku`): a Helm chart with the Deployment, services for the
  public and the management port, PodDisruptionBudget, HorizontalPodAutoscaler, a service
  account without a token, the configuration file as a ConfigMap rendered from `config` (JSON,
  which keeps Helm's numbers integers), the secret (or an existing one), and optional Ingress,
  Gateway API `HTTPRoute`, `ServiceMonitor` and `NetworkPolicy`; `values.schema.json` rejects
  unknown keys and wrong types. Pods run as non-root with a read-only root file system, no
  capabilities, the runtime's seccomp profile and no service account token (the restricted Pod
  Security Standard); they spread over zones and nodes, and roll when the configuration or the
  secret changes. Startup probe on `/health/started` (covering the wait for the database and its
  migrations), liveness on `/health/live`, readiness on `/health/ready`, all on the management
  port. Migrations run in a plain Job named after its contents, not in a Helm hook: hooks
  need the secret before the release exists and GitOps tools render them differently; a job per
  content works with `helm upgrade`, Argo CD and Flux alike, and new pods wait for it.
- **VMs** (`deploy/systemd`): `kikkuroku.service` and `kikkuroku-migrate.service` read the
  secrets as systemd credentials (`LoadCredential`, `file:%d/...`) and run as a dynamic user in a
  sandbox (`systemd-analyze security`: 1.1, "OK"): read-only system, no capabilities, private
  devices, users and `/tmp`, `@system-service` system calls, no writable executable memory.
- **Connections:** each instance opens up to `storage.pool.max_connections` connections (40 by
  default) and one more to listen for invalidations, so replicas × (`max_connections` + 1)
  has to stay below the database's `max_connections`. The Helm chart sizes the pool itself
  from `database.maxConnections` (default 100): an equal share for every pod that may run at
  once - `maxReplicas` (or `replicaCount`), the extra pod of a rolling update and the migration
  job - 9 connections per pod with the chart's defaults; `config.storage.pool.max_connections`
  overrides it. `LISTEN` and the session settings need session pooling: behind
  PgBouncer, use session mode or connect directly.
- Dependency checks, remediation timeframes and the CycloneDX SBOM per release: `docs/supply-chain.md`. Signed images come with release automation.

## Load tests

Keycloak measures itself with a separate project (keycloak-benchmark: Gatling scenarios, a
dataset provider installed into the server to create realms, clients and users, and Grafana
dashboards). Here the load tests are the `load/` workspace, outside the server's workspace so
goose and its dependencies stay out of the server's lock file:

- **Seeding through the import:** `kc-load-seed` writes one realm document per tenant (realm
  `main` with a confidential service that is also a resource server, a public app signing users
  in through the headless API, an admin service whose service account may search users, and the
  users) and `kc-server import --strategy skip` loads them, so a test database is reproducible
  with the server's own tools and no plug-in.
- **Tenant mixes:** `KC_LOAD_TENANTS` tenants with `KC_LOAD_USERS` users each; each load test
  user plays one tenant and user, spread over all of them. Many small tenants and few large ones
  are the same workload with a different spread.
- **Scenarios** (goose weights in brackets): client credentials (3), introspection (3), UMA
  decisions (2), refresh (2), browser-less login - headless start, credentials and the code
  exchange with PKCE (1), and admin user search (1). Requests are named per step, so the report
  separates the login's password check from its code exchange.
- **Thresholds:** a run fails (exit code 1) when a request's p95 exceeds `KC_LOAD_P95_MS`
  (default 250) or its failure ratio exceeds `KC_LOAD_ERROR_RATE` (default 0.01).
- **Results:** `KC_LOAD_RESULTS` names a directory for `summary.json` and `requests.csv` (one
  row per request, naming the tenant mix, so the rows of several runs concatenate into one
  table); `--report-file` adds goose's HTML report. `load/run.sh` seeds, serves the release
  build and runs the test in one go.

### First measurements

One workstation ran server, database and load generator, so absolute numbers are bound to the
host; the shapes hold:

- The two mixes (40 tenants × 25 users, 4 × 250) perform alike, per request and in total:
  tenant layout does not change the cost of a request.
- With 50 users every request kind answers in about the same time, so the closed loop is bound
  by CPU, not by a slow step. Run alone, a token request costs 2-4 ms of CPU in the server and
  3-4 ms in PostgreSQL, although every statement averages far below 0.1 ms: the database's
  cost is the number of round trips.
- A request runs 20-30 statements in three transactions. Two of them are system transactions
  answered from the cache (`BEGIN`, `set_config`, `ROLLBACK`); tenant resolution opens one. The
  cached role and group lookups query the database for the ids they did not find even when
  they found all of them (an empty `IN` becomes `1 = 2`): 5 of a client credentials request's
  20 statements are such lookups.
- A login's password check (Argon2id) is most of its CPU: a request of the login scenario
  (start, credentials, code exchange) costs about 15 ms of the server's CPU on average, a token
  request 2-4 ms.
- No index is missing: the statements filter by primary keys or index prefixes. The only
  sequential scans read tables of under a hundred rows (role mappings, realms, authentication
  sessions), where PostgreSQL prefers them to the index. One plan was wrong, though: looking up
  a client session by its primary key read every session of the client (below).
- The admin API's user search matches substrings and so reads every user of the realm (as
  Keycloak's `LIKE '%…%'` does): about 0.8 ms with 250 users. Realms with very many users would
  need a trigram index and a search written as `LIKE`.

### Fixes

- **No lookups of empty id sets:** the cached role and group lookups load only the ids the
  cache does not hold, and none when it holds all of them; the PostgreSQL repositories answer
  an empty id set without a query.
- **The tenant is resolved once per request:** the rate limiter resolves the request's tenant
  anyway and leaves it with the request (`ResolvedTenant`, together with the address it was
  resolved for); the protocol endpoints, the admin API and the account API take it from there
  and resolve it themselves only when it is missing.
- **Client sessions by their key:** a realm's client sessions belong to few clients, and the
  tenant, realm and client columns depend on each other. The planner multiplied their
  selectivities, expected one row behind the client index and, with generic plans of prepared
  statements, read every session of the client to find one. Dependency statistics on those
  columns (`CREATE STATISTICS … (dependencies)`, migration 0031) make it use the primary key.

Run alone on the same host, client credentials went from 20 to 12 statements and from 3 to 2
transactions per request, and PostgreSQL's CPU per token request fell by about two thirds.
Throughput rose by 67-104 % for client credentials (1,238 → 2,358 requests per second),
introspection (1,344 → 2,746), UMA decisions and admin search, by 47 % for refresh and by 8 % for
logins, which Argon2 bounds. The mixed workload went from about 1,090 to 1,700 requests per
second with either tenant mix. kc-server now spends more CPU per request than the database.


### Against Keycloak

These numbers were measured before the changes under [Closing the gap](#closing-the-gap):
users and revocations were not cached yet, transactions opened on `begin`, and the pool held
10 connections by default (40 now).

`load/keycloak.sh` runs the same scenarios against Keycloak (26.8.2 by default; the numbers below
were measured with 26.8.1) in a container: one realm per
tenant with the same clients, service accounts and users, imported with `--import-realm`, on the
same PostgreSQL and host, after a 60-second warm-up of the JIT. Keycloak signs users in through
its login form (the page, the credentials, the redirect with the code), Kikkuroku through the
headless API; the client keeps no cookies, so every Keycloak login checks the password.

Each scenario alone, 50 users, requests per second (Kikkuroku with its default pool of 10
connections and with 50; Keycloak's default is 100):

| scenario | Keycloak | Kikkuroku, pool 10 | Kikkuroku, pool 50 | statements per request, Keycloak / Kikkuroku |
|---|---|---|---|---|
| client credentials | 3,170 | 2,306 | 2,677 | 2.1 / 11.5 |
| introspection | 6,985 | 2,746 | 3,279 | 2.1 / 12.5 |
| UMA decision | 2,582 | 2,142 | 2,556 | 3.3 / 16.7 |
| refresh | 2,009 | 1,218 | 1,446 | 0.2 / 20.7 |
| admin user search | 4,861 | 1,742 | 2,205 | 3.1 / 20.8 |
| login (3 requests) | 461 | 477 | 508 | 3.2 / 26.0 |

The mixed workload: Keycloak about 2,900-3,000 requests per second, Kikkuroku 2,200 with 50
connections and 1,700 with 10, with either tenant mix and no failures.

- Keycloak caches users, their role and group mappings and revoked tokens in Infinispan besides
  the configuration, and goes to the database only for what it misses there: PostgreSQL spends
  0.03-0.6 ms of CPU per request for it, 1-3.5 ms for Kikkuroku, which reads users, mappings
  and revocations on every request and binds each transaction to its tenant.
- Kikkuroku spends less CPU of its own: client credentials 2.2 against 3.3 ms, UMA decisions
  1.4 against 3.7 ms, refresh 4.0 against 5.9 ms, a login request 18 against 25 ms; the p95 of
  the password step under the mixed workload is 87 against 167 ms.
- A request holds its transaction from the first to the last step, so the pool bounds the
  requests in flight: with 50 concurrent users, 50 connections serve 6-27 % more per scenario
  and 30 % more mixed than the default 10.

### Closing the gap

What Keycloak skipped and Kikkuroku did on every request:

- **Transactions open on their first miss.** `Store::begin` and `begin_system` take no connection;
  the PostgreSQL backend opens the transaction (and binds it to its tenant) when the first
  operation runs, so a request answered from the cache sends nothing to the database. A
  missing tenant fails that first operation with `NotFound`.
- **Users are cached.** Users by id, by username and as service accounts, their role mappings,
  group and organization memberships live in the cache under a scope of their own,
  `Users(tenant, realm)`, below the realm's: a user write invalidates the realm's users, a
  configuration write (deleting a role or a group cascades into the mappings) invalidates both.
  Lists of a container's roles and the resource servers' scopes, resources, permissions and
  policies are cached with the realm's configuration.
- **Revocations are cached as absences.** A token found not revoked stays so until a revocation
  in its realm bumps `Revocations(tenant, realm)`; revoked tokens are always looked up.
- **A refresh writes its user session only when the expiry moved** by a minute, or by a quarter
  of the time left, whichever is less; the tokens carry the refreshed values either way. The
  stored idle expiry lags by less than that step (Keycloak defers these writes and adds a
  two-minute window to its idle timeouts). Client sessions are written on every refresh, as
  refresh token rotation needs them.
- **The pool holds 40 connections by default** (Keycloak: 100); two instances and their
  listeners still fit PostgreSQL's default of 100 connections.
- Foreign keys of mappings, memberships, consents and authentication sessions have indexes, as
  Keycloak's `IDX_*` do; client sessions have dependency statistics (migration 0031).

Each scenario alone, 50 users, defaults of both servers, requests per second:

| scenario | Keycloak 26.8.1 | Kikkuroku | statements per request, Keycloak / Kikkuroku |
|---|---|---|---|
| client credentials | 3,170 | 7,773 | 2.1 / 0 |
| introspection | 6,985 | 29,615 | 2.1 / 0 |
| UMA decision | 2,582 | 33,733 | 3.3 / 0 |
| admin user search | 4,861 | 6,150 | 3.1 / 5.2 |
| refresh | 2,009 | 2,274 | 0.2 / 9.3 |
| login (3 requests) | 461 | 538 | 3.2 / 21.1 |

The mixed workload: about 12,300 requests per second with 40 tenants of 25 users and 11,800
with 4 tenants of 250, against Keycloak's 2,900 and 3,000; no failures.

## Session storage

Keycloak kept sessions in Infinispan only until version 25; since 26 they are persisted in the
database by default, while Infinispan holds them in memory and collects their refresh times to
write them in batches (Keycloak's refresh above sends 0.2 statements). On PostgreSQL it commits
session and event writes with `synchronous_commit` off (`async-commit`, on by default), so a
crash or a failover may lose the last fraction of a second of them. Here user sessions, client
sessions, authentication sessions, single-use entries and login failures are rows in PostgreSQL,
written in the request's transaction and committed durably.

Measured on the code above (decision 2), each scenario alone, 50 users, 40 tenants of 25 users,
30 seconds, on the same host as before:

| | refresh | login request (3 per login) |
|---|---|---|
| requests per second | 2,436 | 517 |
| CPU per request, kc-server / PostgreSQL | 2.97 / 0.93 ms | 18.1 / 2.8 ms |
| CPU per request, Keycloak / its PostgreSQL | 5.87 / 0.03 ms | 25.3 / 0.58 ms |
| round trips to PostgreSQL per request, of them on session tables | 9.2, 3.1 | 16.1, 5.1 |
| PostgreSQL execution time per request, of it on session tables | 0.36 ms, 0.30 ms (82 %) | 1.53 ms, 1.13 ms (74 %) |

- **The database is not what runs out.** PostgreSQL spends a third (refresh) to a sixth (login)
  of the CPU an instance spends on the same request. Instances scale out and the database up, so
  a database core keeps up with three to six instance cores of session work: about 1,000
  refreshes per second per database core. Keycloak's sizing guide budgets 0.35 to 0.7 vCPU of
  its database per 100 logins, logouts and refreshes per second; here 100 refreshes per second
  take 0.09 database vCPU and 100 login requests 0.28.
- **Overall cheaper than Keycloak:** a refresh costs 3.9 ms of CPU on both sides together
  against Keycloak's 5.9 ms, a login request 20.9 ms against 25.9 ms; Keycloak moves the cost
  into its instances.
- **What a session store would save** is at most the database's share: session tables are most
  of its time per request, while BEGIN, the tenant binding, savepoints and COMMIT would remain
  for the rest of the transaction or move to the other store's round trips.

Decided: sessions stay in PostgreSQL; no Redis or Valkey backend for 1.0.

- **Failover loses nothing.** Redis and Valkey replicate asynchronously (`WAIT` makes a write
  wait for replicas, but a failover may still promote one that missed it), so a failover loses
  acknowledged writes: a used authorization code or a rotated refresh token is accepted again,
  an ended session or a lockout disappears. A synchronous PostgreSQL standby loses no commit.
  Keycloak's asynchronous session commits have the same weakness, so every session write here
  commits durably.
- **One transaction.** A login commits the session, its authorization code (a single-use entry),
  the login event, the events queued for sinks and the e-mails together; two stores would need a
  protocol between them for the case where one commits and the other does not.
- **One stateful service** to run highly available, back up and size, where the measurements
  ask for no second one.

When the database's CPU rather than the instances' bounds a deployment's session load, the
first step is fewer round trips per session write within the same contract (a refresh spends 4
of its 9 on BEGIN, the tenant binding and COMMIT, 2 on the savepoint around its write); a
separate backend can still implement the session repositories behind the same traits.
