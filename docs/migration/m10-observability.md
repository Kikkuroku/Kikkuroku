---
title: "M10 - observability & operations (kc-server::telemetry)"
sidebar:
  label: "M10 - Observability & operations"
  order: 10
---

| Keycloak | Kikkuroku |
|----------|-------------|
| Management interface, `http-management-port` (default `9000`), `http-management-host` | `[management] bind` (default `127.0.0.1:9000`: health and metrics are for the host itself until the operator names an address; the container image and the Helm chart set `0.0.0.0:9000`, where the container's network is the boundary); always on. Startup warns while the listener is reachable from other hosts and `management.metrics_token` is unset |
| `metrics-enabled`, `health-enabled` (both off by default) | always served on the management listener; no switches |
| `http-management-health-enabled=false` (health on the main port) | `management.health_on_public_port = true` (default `false`) |
| `legacy-observability-interface` | not ported (deprecated) |
| `/health`, `/health/live`, `/health/ready`, `/health/started` | the same; `/health` answers like `/health/ready` |
| MicroProfile health checks (`database connections health check`, cluster checks) | `{"status", "checks": [{"name", "status", "reason"?}]}`: `storage` (a system transaction opens and rolls back), `serving` (down once shutdown starts) and the extensions' checks (`Extensions::with_health_check`, the `HealthCheck` trait); each check gets 5 seconds |
| `shutdown-delay` (default `1s`), `shutdown-timeout` (default `10s`) | `[shutdown] delay_secs` (default `1`), `timeout_secs` (default `10`) |
| (none) | intervals of the jobs (`jobs.purge_interval_secs`, `jobs.federation_sync_interval_secs`, `jobs.outbox.interval_secs`, `jobs.events.interval_secs`) and timeouts of outbound requests (`brokering`, `client_jwks`, `backchannel_logout`, `smtp_tokens`, `authentication_channel`, `event_webhook.delivery`) are `NonZeroU64` seconds: zero fails the configuration, where it would stop a job at startup or fail every request |
| Micrometer + Quarkus Prometheus registry | `metrics` facade + `metrics-exporter-prometheus`, rendered on scrape |
| `tracing-enabled`, `tracing-endpoint` (default `http://localhost:4317`), `tracing-protocol=grpc` | cargo feature `otel` + `[telemetry] otlp_endpoint` (unset: no export); OTLP/gRPC only |
| `tracing-service-name` (default `keycloak`) | fixed `service.name = kikkuroku` |
| `tracing-sampler-type` (default `traceidratio`), `tracing-sampler-ratio` (default `1.0`) | `[telemetry] sample_ratio` (default `1`, from 0 to 1): a parent-based trace id ratio sampler, so a caller's decision carries over and only traces starting here are sampled by ratio; a ratio outside 0 to 1 fails the configuration |
| `tracing-compression`, `tracing-header-*`, `tracing-resource-attributes` | not yet: no compression, headers or extra resource attributes |
| W3C trace context in and out (Quarkus OpenTelemetry) | the same with the `otel` feature: `traceparent`/`tracestate` of a request from a trusted proxy (`http.proxies.trusted`) make it a child of the caller's trace, and the JWKS fetches, back-channel logouts, identity provider calls and SMTP token requests carry the trace context of the current span |
| `telemetry-*` (OTLP logs and metrics) | not planned: logs stay on stdout, metrics on Prometheus (decision 17) |
| `event-metrics-user-enabled`, `event-metrics-user-tags`, `event-metrics-user-events` | always on, labels `event` and `error`; `[telemetry] realm_labels = true` adds `tenant_id` and `realm_id` to the event counters (ids, not names); no client or identity provider labels |

## Management listener

- A second `axum` listener on `management.bind` serves `/metrics` and the health endpoints;
  the public listener serves neither unless `health_on_public_port` is set
  (`/metrics` never). Neither listener has its own TLS: put the management port on a private
  network (Keycloak can inherit the main interface's HTTPS settings).
  The listener's default address is loopback, so a server started without a `[management]`
  section exposes neither metrics nor health reasons to its network (Keycloak's management
  interface listens on every address). Whoever needs it from another host sets
  `management.bind`; the container image does (`KC_MANAGEMENT__BIND=0.0.0.0:9000`), as does
  the Helm chart. Startup logs a warning while the listener is beyond loopback and
  `management.metrics_token` is unset. The chart refuses `secret.metricsToken` together with
  `secret.existingSecret`, a combination that used to leave `/metrics` open without a word:
  the token belongs into the existing secret, its key into `metrics.tokenKey`.
- Both listeners share one `CancellationToken`; either listener stopping on its own cancels
  it, and the purge, outbox and metrics upkeep jobs end with it.
- SIGINT/SIGTERM starts the shutdown: readiness fails at once (`serving` down) while both
  listeners keep serving for `shutdown.delay_secs`, so load balancers take the instance out
  first; then the token is cancelled, the listeners stop accepting, and requests in flight get
  `shutdown.timeout_secs` to finish before the server stops anyway.
- `/health/live` and `/health/started` answer `UP` whenever the listener answers: the listeners
  open only after migrations, the bootstrap and the startup import, so a probe meeting a
  closed port is the "not started" Keycloak reports. Readiness is `503` while any check is
  down. Migrations have no check of their own: they run before the listeners open, and keys
  are read from storage per request, which the `storage` check covers.
- Requests to the management listener are neither traced nor counted, so scrapes and probes do
  not show up in HTTP metrics or exported traces.
- `management.metrics_token` (a secret, `file:` and `env:` references taken) makes `/metrics`
  ask for `Authorization: Bearer <token>`, compared in constant time; anything else gets `401`
  with `WWW-Authenticate: Bearer`. Health stays open for the platform's probes. The Helm chart
  sets it from `secret.metricsToken` (or `metrics.tokenKey` of an existing secret) and gives
  its ServiceMonitor the same key as `authorization`. Keycloak's metrics have no
  authentication of their own.

## Metrics

`/metrics` is the Prometheus text format (`text/plain; version=0.0.4`). The recorder is
process-wide (`Metrics::install` installs it once and hands out handles); histogram samples are
drained by an upkeep job every 5 s. Duration histograms (`*_seconds`) use the buckets
0.005 … 10 s of the OpenTelemetry HTTP semantic conventions; the storage histograms
(`kc_storage_*`) use 0.0005 … 5 s, since most statements take less than a millisecond.

| Kikkuroku | Labels | Keycloak |
|-------------|--------|----------|
| `http_server_requests_total` | `method`, `route`, `status` | `http_server_requests_seconds_count` (`method`, `uri`, `status`, `outcome`) |
| `http_server_request_duration_seconds` (histogram) | `method`, `route`, `status` | `http_server_requests_seconds_sum`/`_bucket` (buckets only with `http-metrics-histograms-enabled`) |
| `kc_tokens_issued_total` | `grant_type` | - |
| `kc_login_events_total` | `event`, `error` (+ `tenant_id`, `realm_id`) | `keycloak_user_events_total` (`realm`, `client_id`, `idp`, `event`, `error`) |
| `kc_event_deliveries_total` | `sink`, `outcome` = `delivered`/`retried`/`given_up` | - (listeners run once, in process) |
| `kc_event_outbox_lag_seconds` (gauge) | - | - |
| `kc_admin_events_total` | `operation`, `resource`, `error` (+ `tenant_id`, `realm_id`) | - (admin events are not counted) |
| `kc_purge_runs_total` | `outcome` = `success`/`failure`; a round that could not purge every tenant is a `failure`, and what it removed is still counted | - (scheduled tasks are not measured) |
| `kc_purge_removed_entries_total` | - | - |
| `kc_purge_duration_seconds` (histogram) | - | - |
| `kc_outbox_emails_total` | `outcome` = `sent`/`retried`/`given_up` | - (e-mails are sent inside requests) |
| `kc_cache_hits_total`, `kc_cache_misses_total` | - | `vendor_statistics_hit_times_seconds_count`, `vendor_statistics_miss_times_seconds_count` (per Infinispan cache) |
| `kc_cache_evictions_total` | `cause` = `size`/`expired` | `vendor_statistics_evictions` (size only) |
| `kc_cache_entries` (gauge) | - | `vendor_statistics_approximate_entries` |
| `kc_storage_begin_duration_seconds` (histogram) | - | `agroal_awaiting_count` shows waiting threads instead of the wait |
| `kc_storage_operation_duration_seconds` (histogram) | `entity`, `operation` = `read`/`write`/`delete` | - (Hibernate statistics are off) |
| `kc_storage_commit_duration_seconds` (histogram) | - | - |
| `kc_storage_conflicts_total` | `operation` = `begin`/`read`/`write`/`delete`/`commit` | - |
| `kc_password_verifications_total` | `algorithm` (the stored hash's PHC id, e.g. `argon2id`, `pbkdf2-sha512`) | - (see m3-crypto.md) |
| `kc_storage_pool_connections` (gauge) | `state` = `idle`/`in_use` | `agroal_available_count`, `agroal_active_count` |
| `kc_storage_pool_max_connections` (gauge) | - | - (`db-pool-max-size` is configuration) |
| `kc_password_hashes` (gauge) | `state` = `running`/`waiting` | - (the Argon2 provider's `cpuCores` semaphore is not measured, see m3-crypto.md) |
| `kc_password_hashes_max` (gauge) | - | - |
| `kc_requests_limited_total` | `class` = `realm`/`admin` | - (no rate limits, see m21-ha.md) |
| `kc_component_calls_total` | `point`, `origin` = `operator`/`realm`, `outcome`, `component` (realms' only with `realm_labels`), realm labels | - (no WebAssembly components, see m24-wasm-extensions.md) |
| `kc_component_call_duration_seconds` | `point`, `origin` | - |

Label rules - bounded cardinality, no identifiers:

- `route` is the matched route template (`/t/{tenant}/realms/{realm}/protocol/openid-connect/token`),
  never the requested path; requests no route matches share `route="unmatched"`. Keycloak's
  `uri` is a template too.
- `method` is one of the nine standard methods or `_OTHER`; `status` is the class (`2xx`, `4xx`,
  …; `other` for codes ≥ 600) instead of the exact code, and there is no `outcome` label (it
  would repeat the class).
- Tenant, realm, client and user identifiers are never labels. Per-tenant breakdowns are an
  opt-in for later (decision 17); traces carry the tenant and realm instead.
- `error` is an OAuth error code (`invalid_client`, `invalid_grant`, …) or the server's own
  (`not_found`, `server_error`, `temporarily_unavailable`), empty on success - the empty value
  follows Keycloak.

Every login and admin event a realm publishes is counted, whether or not the realm stores
events or names any listener: the event publisher hands each one to listeners of every realm
(`EventPublisher::with_listener_everywhere`), among them the counter, after the transaction
committed. That covers browser logins and their failures, lockouts
(`user_disabled_by_temporary_lockout`, `user_disabled_by_permanent_lockout`), logouts,
required actions, account and admin changes. The OIDC endpoints that do not record events are
counted where they answer: token requests per grant (`code_to_token`, `refresh_token`,
`client_login`, `token_exchange`, `jwt_authorization_grant`; device code and CIBA have no event
kind yet),
`introspect_token`, `revoke_token`, `user_info_request` and `retrieve_provider_token` (m14).
Requests that do not reach a realm
(unknown tenant or realm) are not events. `kc_tokens_issued_total` counts successful token
responses only; failures appear as login events with their error.

Cache statistics are the cumulative counters of the configuration cache
(`kc_cache::CachedStore::stats`), sampled when `/metrics` is rendered; with the cache disabled
they are absent. Evictions count the entries the cache removed on its own: `size` to stay
within `cache.max_entries` and `cache.max_bytes`, `expired` after `cache.time_to_live`.
Invalidations do not remove entries (they move epochs, and the next read of a lookup replaces
its outdated value, see m2-cache.md), so they are not evictions; a flush after missed
invalidations empties the cache and shows in `kc_cache_entries` only. The entry count is
approximate, as the cache settles removals lazily. Per-entity breakdowns are not exposed.

Storage metrics come from the PostgreSQL backend, which reports every transaction begin,
repository operation and commit to a `kc_storage::StorageObserver`; the server's
`StorageMetrics` records them. The memory backend reports nothing.

- `kc_storage_begin_duration_seconds` includes the wait for a pooled connection, so a
  saturated pool shows up there (Keycloak reports waiting threads, `agroal_awaiting_count`,
  which sqlx does not expose).
- `kc_storage_operation_duration_seconds` times each repository operation, its savepoint
  included for writes, by entity kind (`user`, `client scope`, …) and access. Rollbacks and
  transactions dropped without a commit are not timed.
- `kc_storage_conflicts_total` counts work that failed on a concurrent change (serialization
  failures, deadlocks, lock timeouts, stale versions). The server does not retry them itself:
  the caller is told to retry (`409` from the admin API, `503` elsewhere), so this counts the
  retries asked for.
- Pool gauges are sampled when `/metrics` is rendered: idle and in-use connections and the
  pool's maximum.

## Tracing

- Every public request runs in an `INFO` span `request` with `method` and `route` (template), then
  `status` and `latency_ms` when the response is ready, and `tenant` and `realm` (names) once a
  realm route resolved them. Keycloak puts `kc.realmName`, `kc.clientId`, … on its spans; client,
  session and token attributes are still missing here.
- Logs keep going through the non-blocking writer (plain or JSON); a `DEBUG` event
  `request finished` carries the span fields.
- No value starts a line of its own: JSON escapes control characters, and the plain format
  writes them as escapes (`\n`, `\u{1b}`). Keycloak keeps line breaks out of its event
  listener's lines only (`sanitize`, on by default); here every line of either format is kept
  to one.
- No value reads as further fields of its line: the plain format writes a field's value as it
  is only when it is one token (no whitespace, `=`, `"` or `\`) or already one string in
  quotes, and otherwise in quotes with its own quotes escaped, whether the call site recorded
  it with `%`, `?` or as a string. So the text of a remote server (an identity provider's
  `error_description`, an LDAP or extension failure) logged as `error = %err` stays one value
  (`error="x kind=refused"`) and cannot pass for the line's `kind=`, `actor=` or `status=`.
  Multi-word values therefore carry quotes in plain lines; messages are written as they are,
  and JSON output is unchanged.
- With the `otel` feature and `telemetry.otlp_endpoint` set, a `tracing-opentelemetry` layer sends
  spans in batches over OTLP/gRPC (`tonic`). An `https` endpoint is reached over TLS (rustls),
  its certificate verified against the Mozilla root store and the certificate authorities of the
  PEM file `telemetry.otlp_trust_anchors`, read at startup; a file without certificates stops
  the start. An `http` endpoint gets plain HTTP/2, for collectors on the same host or network.
  The span is named `{method} {route}` with kind `server` and status `error` on 5xx; status and
  latency are recorded as signed integers because the exporter turns unsigned ones into strings.
  A trace context is continued only when the request's peer is a trusted proxy
  (`http.proxies.trusted`); any other request starts a trace of its own (M22). A client could
  otherwise choose the trace id its requests are logged and exported under, set the sampled
  flag to pass `telemetry.sample_ratio`, and have its `tracestate` sent on in the server's
  requests to JWKS hosts, identity providers and back-channel logout endpoints. Without
  trusted proxies every trace starts at the server; a proxy that should not pass its clients'
  trace context on has to strip it itself.
  At shutdown the provider is flushed on a blocking thread. Without the feature a configured
  endpoint only produces a warning.
- Storage work of the PostgreSQL backend runs in `INFO` spans `storage` below the span it is
  done for (`timed` in `kc-storage-postgres`): beginning a transaction, each repository
  operation and the commit. Their attributes follow OpenTelemetry's database conventions
  (`db.system.name = "postgresql"`, `db.operation.name` = `begin`, `read`, `write`, `delete` or
  `commit`, `db.collection.name` = the entity) with `tenant_id` for tenant transactions; they are
  named `{operation} {entity}` (`read user`), kind `client`, status `error` when the work failed.
  The realm is the request span's: repository operations take it as an argument the session
  does not keep. Keycloak traces JDBC statements through Quarkus (`quarkus.datasource.jdbc.tracing`)
  instead, one span per statement; here one span covers an operation, whatever statements it
  runs, and the cache answers without one. The in-memory backend has no spans.
- The `tracing` filter (`log.filter`) also decides which spans are exported.
- Trace context goes through `TraceContextPropagator` with small adapters over `http::HeaderMap`
  (no `opentelemetry-http` dependency); `outbound::traced` adds it to every outgoing request
  builder, and does nothing without the feature.

## Event listeners and sinks

Realms name what receives their events in `/settings/events` (`listeners`). A name is either a
listener or a sink. Besides the extensions' ones, the server has:

| Keycloak | Kikkuroku |
|----------|-------------|
| `jboss-logging` (on by default) | listener `log`: one `INFO` line per event through `tracing` (kind, realm, user, client, error; for admin events operation, resource and path). Not named by default |
| `email` | listener `email` (m11-email.md) |
| no webhook listener (extensions such as `keycloak-events`) | sink `webhook`, when `[event_webhook]` is configured: each event is posted as the payload below, signed as [Standard Webhooks](https://www.standardwebhooks.com/) (`webhook-id` = event id, `webhook-timestamp`, `webhook-signature: v1,<base64 HMAC-SHA256 of "id.timestamp.body">`) |

- **Listeners** (`EventListener`) run in process after the commit, once. A listener that fails
  or a process that stops loses the event. Keycloak's listeners work the same way.
- **Sinks** (`kc_core::EventSink`) get events through the event outbox, at least once each.
  - The publisher queues an `OutgoingEvent` per sink in the transaction that records the event,
    so nothing is queued for work that rolls back.
  - Sinks are registered like listeners. `EventPublisher::with_sink` registers one that realms
    name, and `with_sink_everywhere` one that gets every realm's events. Extensions use
    `Extensions::with_event_sink` and `with_event_sink_everywhere`.
  - `deliver(&Event)` makes one attempt. It answers `SinkError::retryable` (worth another
    attempt) or `SinkError::permanent`.
  - The event id stays the same across repeats, so receivers can drop duplicates. Order is not
    kept: deliveries run concurrently and retries come later.

### Payload (version 1)

Sinks that send events on use `event_payload::EventPayload`, JSON in camelCase:

```json
{"version": 1, "tenantId": "…", "realmId": "…", "type": "login" | "admin", "event": {…}}
```

`event` is the event as the admin API lists it. Admin events include the `actor` (realm,
client, user, IP address). `version` (`PAYLOAD_VERSION`) changes only when receivers have to
adapt.

### Event outbox

- **Storage:** `OutgoingEventRepository` offers `enqueue`, `get`, `due(now, limit)` across the
  tenant's realms (earliest first; PostgreSQL holds them for the transaction and skips those
  another holds), a versioned `update`, `delete` and `oldest`. Entries
  hold the sink id, the event, `attempts`, `next_attempt_at` and `last_error`. Deleting a realm
  deletes its entries. In PostgreSQL the table `outgoing_events` is under row-level security,
  with indexes on `(tenant_id, next_attempt_at, id)` and `(tenant_id, created_at)`.
- **Job** (`jobs::EventOutboxJob`, started by `serve`): the same claim, settle and back-off as
  the e-mail outbox (m11-email.md), configured under `[jobs.events]` with the same keys and
  defaults as `[jobs.outbox]`. Tenants are served 8 at a time, each for the time between two
  rounds, as there: a tenant's slow sink delays its own events, not the round.
  - It runs every `interval_secs` and whenever a dispatch that queued events was sent after
    its commit (`EventPublisher::queued`). Its first round, at startup, delivers what an earlier
    process left behind. It runs in the background, so a sink that is down never delays
    startup.
  - Delivered: the entry is deleted.
  - Retryable with attempts left: `last_error` is kept and the entry waits for its retry.
  - Otherwise the entry is deleted with a warning: permanent failures, the last attempt, and
    sinks the server no longer has. No event is recorded about it, since that event would go
    to the same sinks.
- **Metrics:**
  - `kc_event_deliveries_total{sink, outcome}`;
  - `kc_event_outbox_lag_seconds`: how long the oldest queued event had waited at the start of
    the last round, 0 when nothing is queued.

### Webhook sink

- `event_webhook.secret` is a Standard Webhooks secret (`whsec_` and base64, whose bytes are
  the key) or any other text, whose bytes are the key. A malformed one fails the
  configuration.
- One attempt per delivery, within `delivery.timeout_secs` (5):
  - `2xx` is delivered;
  - an unreachable receiver, `429` or a server error is retryable;
  - other answers are permanent, and so is an `http` URL without `delivery.allow_http`.

## Logs

| Keycloak | Kikkuroku |
|----------|-------------|
| `log-console-include-trace` (trace and span ids in log lines when tracing is on) | the request span carries `request_id` always and `trace_id` when spans are exported; JSON logs (`log.format = "json"`) show the fields of the current span on every line |
| no request id | `X-Request-Id`: taken from the request when it is printable ASCII without spaces and at most 128 characters, else a new UUIDv7; sent back on every answer of the public listener |
| secrets masked case by case | `Debug` of types holding secrets prints `***`: `Secret`, `SecretHash` (its algorithm only), OAuth request parameters (`Params`: only non-secret parameters such as `client_id`, `scope`, `redirect_uri` show their values), login forms (`Form`: field names only), signed tokens and token responses, the device authorization's codes, the identity cookie and imported Keycloak password hashes. Each has a test |

### Security events

Keycloak logs failed logins as events, and nothing for refused admin requests or forged forms.
Here, security events go to the log under the target `security` (OWASP ASVS 16.3), at `info`.
Operators can route them apart by that target, and a filter such as `warn,security=info` keeps
them while it quiets the rest. The `kind` field names the event:

| `kind` | When | Fields besides the span's |
|---|---|---|
| `refused` | any answer of the public listener with 401, 403 or 429: tokens missing or refused, roles lacking, the realm's TLS requirement, rate limits | `status`, `path` (no query), `client` (the resolved address), `reason` (the admin API's problem code, e.g. `forbidden` or `error-realm-admin-only`) |
| `foreign_origin` | a login page answer, logout or action link confirmation posted from another origin | - |
| `forged_form` | a login page answer whose form token its session did not issue | - |
| `foreign_browser` | a login session continued by a browser it is not bound to | - |

The request span adds the method, route, request id, tenant and realm. Once the admin or account
API authenticated the request, it also adds `actor`, the user's id (a service account's for
client credentials). The span carries it into exported traces too.

Kafka comes as the example component `kafka_events`, which produces through the Kafka REST API
(m24-wasm-extensions.md, "Kafka"), instead of a producer in the server.
