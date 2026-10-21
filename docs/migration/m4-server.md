# M4 — runtime & server (`kc-server`)

| Keycloak | keycloak-rs |
|----------|-------------|
| Quarkus, `kc.sh start`, `keycloak.conf` + `KC_*` env | `axum` + `tokio`; defaults → TOML (`KC_CONFIG`) → `KC_*` env with `__` separators |
| `KeycloakSession` per request | `RealmRequest` extractor: resolved tenant + realm + tenant-bound transaction |
| One realm namespace per installation | tenant resolution: `path` (`/t/{tenant}/realms/...`) or `host` (`{tenant}.{domain}`) |
| `master` realm | `master` realm inside the *system* tenant (`tenancy.system_tenant`) |
| `KC_BOOTSTRAP_ADMIN_USERNAME/PASSWORD` | `KC_BOOTSTRAP__ADMIN_USERNAME/PASSWORD`, idempotent |
| `/health/live`, `/health/ready` on the management port | same paths on the management listener since M10 ([m10-observability.md](m10-observability.md)) |
| Scheduled tasks (`ClearExpiredEvents`, ...) | `jobs::spawn_purge` over all tenants, stops on shutdown |

Notes:

- Unknown, invalid or disabled tenants and realms all answer `404 not_found` — responses do not
  reveal whether a tenant exists.
- Issuer URLs follow the resolution mode (`TenantResolution::issuer`).
- Storage: `storage.kind = "memory" | "postgres"`; the cache (`[cache]`) wraps either.
  `cache.invalidation = "postgres"` keeps the caches of several instances in step
  ([m2-cache.md](m2-cache.md#several-instances)).
- Errors use the OAuth shape `{"error", "error_description"}`.

Not done yet: provider registry (introduced with the first pluggable providers in M6/M7).
Prometheus metrics, OpenTelemetry and the management port came with M10.
