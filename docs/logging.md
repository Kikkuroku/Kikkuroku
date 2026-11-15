---
title: "Logging"
---

This page is an inventory of every record the server keeps of what happens, and every record it hands to others (OWASP ASVS 16.1.1). For each one it gives:
- what it records, and in what format;
- where it is stored;
- who can read it, and for how long it is kept.

The server stores only events. The operator's platform keeps everything else, so retention and access for those are the operator's decisions. The milestone documents hold the details: [m5](migration/m5-sessions-events.md) for events, [m10](migration/m10-observability.md) for logs, traces and metrics. What personal data each record holds is in [data-protection.md](data-protection.md).

## Inventory

| Record | What it records | Format | Stored | Read by | Kept |
|---|---|---|---|---|---|
| Server log | Startup, configuration warnings, failures (storage, keys, providers, directories, deliveries), jobs, security events, event listener lines | Plain (default) or JSON (`log.format`), one line per event, UTC timestamps | Standard output, through a non-blocking writer; the platform collects it (Kubernetes' log collector, journald) | Whoever the platform lets read it | The platform's retention |
| Security events | Every 401, 403 and 429 answer, forms posted from other origins, forged form tokens, logins continued by other browsers | Server log lines under the target `security`, with the request span's fields | The server log | As the server log | As the server log |
| Traces | One span per request: route template, status, latency, tenant, realm, request id, actor | OTLP over gRPC | The collector at `telemetry.otlp_endpoint` (with the `otel` feature) | Its backend's users | Its backend's retention |
| Metrics | Counters and histograms without user or client ids. Tenant and realm ids appear only with `telemetry.realm_labels` | Prometheus text | `/metrics` on the management listener, scraped by the platform | Whoever reaches the management port (no authentication) | The metrics store's retention |
| Login events | Logins, logouts, code and token exchanges, account changes, with the error: user, session, client, address, details | Rows, read as JSON | `login_events` in PostgreSQL, per tenant under row-level security, when the realm stores them (off by default) | Administrators with `view-events`, at `GET /events` | The realm's `expiration`; without one, until the realm is deleted |
| Admin events | Every change through the admin API: operation, resource, path, actor (realm, client, user, address), optionally the representation | Rows, read as JSON | `admin_events` in PostgreSQL, per tenant under row-level security, when the realm stores them (off by default) | Administrators with `view-events`, at `GET /admin-events` | The realm's `expiration`; without one, until the realm is deleted |
| The `log` listener | One line per event a realm sends it: kind, realm, user and client ids, the error; for admin events the operation, resource and path | A server log line at `info` | The server log | As the server log | As the server log |
| The `webhook` sink | Whole events, addresses, details and representations included | JSON payload, signed as Standard Webhooks | The receiver at `event_webhook.url`; `outgoing_events` until delivered or given up | The receiver's users | The receiver's retention |

Not this server's: PostgreSQL's own logs, and the access logs of the proxy or ingress in front of the server.
- **Proxy access logs** record full URLs. Query strings carry authorization codes, action tokens and logout hints.
  - The codes and action tokens are single-use and short-lived, but the URLs should still be kept as short and as restricted as the server log.
  - Better: log paths without queries.

## Settings

- **Filter:** `log.filter` takes `tracing` filter directives (default `info`).
  - `warn,security=info` keeps the security events while it quiets the rest.
  - Operators who keep security events longer route the target `security` apart.
- **Format:**
  - The Helm chart and the systemd example log JSON. Each JSON line carries the fields of the current request span: request id, route, tenant, realm, actor.
  - Both formats escape control characters, so no value starts a line of its own.
- **What never reaches a record:**
  - Secrets, passwords and tokens: the `Debug` output of types holding them is redacted.
  - Addresses appear only in security events and stored events.
  - Users appear by id; profile fields don't (exceptions in [data-protection.md](data-protection.md)).
- **Events:** `/settings/events` decides which events a realm stores and for how long, and which listeners and sinks receive them. It needs `manage-events`, so `manage-realm` alone cannot switch auditing off.

## Uses

- **Investigation:**
  - Start from security events, or from the request id an answer carried (`X-Request-Id`).
  - A line's trace id leads to its trace. Its actor, realm and time lead to the stored login and admin events, which name sessions and addresses.
- **Audit:** admin events record who changed what. Turn them on with an expiration that fits the audit's needs.
- **Operations:** metrics and traces show load and latency; warnings and errors show failing dependencies.
