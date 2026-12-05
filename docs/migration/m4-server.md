---
title: "M4 - runtime & server (kc-server)"
sidebar:
  label: "M4 - Runtime & server"
  order: 4
---

| Keycloak | Kikkuroku |
|----------|-------------|
| Quarkus, `kc.sh start`, `keycloak.conf` + `KC_*` env | `axum` + `tokio`; defaults → TOML (`KC_CONFIG`) → `KC_*` env with `__` separators |
| `KeycloakSession` per request | `RealmRequest` extractor: resolved tenant + realm + tenant-bound transaction |
| One realm namespace per installation | tenant resolution: `path` (`/t/{tenant}/realms/...`) or `host` (`{tenant}.{domain}`), plus each tenant's own domains in both modes |
| `hostname` / `hostname-admin` options (one frontend host per installation) | per tenant: an optional canonical domain (the host of its issuers) and aliases that serve in place or send browsers to the canonical domain |
| `master` realm | `master` realm inside the *system* tenant (`tenancy.system_tenant`) |
| `KC_BOOTSTRAP_ADMIN_USERNAME/PASSWORD` | `KC_BOOTSTRAP__ADMIN_USERNAME/PASSWORD`, idempotent |
| Secret options from a Java keystore config source (`config-keystore`), `*-file` options of some settings | Secret settings (`storage.url`, `bootstrap.admin_password`, `bootstrap.admin_client.secret`, `event_webhook.secret`) take `file:<path>` (the file's content without line breaks at its end) or `env:<VARIABLE>` in place of the value, resolved once while the configuration loads, before the runtime starts. A file or variable that is missing stops the server with its name, never its content. Other settings take values only; a secret that begins with `file:` or `env:` has to be given by reference. A secret setting given by value in a `KC_` variable is the variable's text exactly as written (`12345678`, `true`, `0123`, surrounding quotes and spaces included): the environment's values are otherwise read as typed ones, which would turn an all-digit password into a number, drop leading zeros and quotes, and refuse it with a message showing it. In a configuration file a secret has to be a string; a number or boolean there is refused with an error that names the setting and never the value |
| `/health/live`, `/health/ready` on the management port | same paths on the management listener since M10 ([m10-observability.md](m10-observability.md)) |
| Scheduled tasks (`ClearExpiredEvents`, ...), run by the cluster's coordinator | `jobs::spawn_purge` over all tenants on one instance at a time (a job lease, [m21-ha.md](m21-ha.md#periodic-jobs)), stops on shutdown; `jobs::OutboxJob` sends queued e-mails (M11) |
| SPIs, `ProviderFactory` jars in `providers/`, `kc.sh build`, `spi-<spi>-<provider>-<option>` options | compiled-in extensions: a binary of its own calls `kc_server::cli::main(&[Box::new(MyExtension)])` (the stock binary passes none). An `Extension` names itself and its configuration section (`[extensions.<name>]`, `KC_EXTENSIONS__<NAME>__<KEY>`, read with `ExtensionConfig::parse`) and adds to `Extensions`: flow steps, required actions, protocol and IdP mappers, IdP connectors, presets, event listeners, an admin authorizer and realm routes. A section naming no extension, or one its extension cannot read, stops the server. A provider of a built-in one's id replaces it. WebAssembly components are extensions too (m24-wasm-extensions.md) |
| `RealmResourceProvider` at `/realms/{realm}/{provider-id}` | `Extensions::with_realm_route(path, route)` at `…/realms/{realm}/ext/{path}`, answered at every host of the tenant; handlers take `RealmRequest` (tenant, realm, transaction to commit or roll back) or `RealmBearer` (that and an active access token of the realm, else 401), and answer `ApiError` (storage, crypto and OAuth errors convert into it) |

Notes:

- Unknown, invalid or disabled tenants and realms all answer `404 not_found` - responses do not
  reveal whether a tenant exists.
- Issuer URLs follow the resolution mode (`TenantResolution::issuer`), unless the tenant has a
  canonical domain: then every issuer of the tenant is `{scheme}://{canonical}{port}/realms/{realm}`
  with the public URL's scheme and port, whichever host a request used.

## Tenants' own domains

`TenantResolution::address` names the tenant of a request: by the `{tenant}` path segment or the
host's one label below the server's domain, otherwise by the `Host` header as one of the tenants'
own domains (`TenantRepository::get_by_domain`, cached). In path mode the realm routes are also
mounted at the root (`/realms/{realm}/...`, `/admin/v1/...`) for requests arriving at a tenant's
domain. Operators set a tenant's domains through the tenant API (m8-admin-api.md):

| Setting | Effect |
|---------|--------|
| no domains | the server's address of the tenant only, issuers on it |
| `canonical` | issuers on that host; the server's address and the aliases keep working |
| alias `serve` | answers everything in place, under the tenant's issuers; without a canonical domain this is a plain alias |
| alias `redirect` | browser entry points (discovery, authorization, device page, login pages, action links, logout, broker endpoints) answer `307` to the same path on the canonical domain, so logins, SSO cookies and discovery live on the issuer's host; tokens, keys, user info, introspection, revocation, PAR, device authorization, CIBA, stored provider tokens, the admin and account APIs and extension routes answer in place, never with a `3xx` (an integration test asks each of them at a redirecting alias). Needs a canonical domain |

A domain belongs to one tenant (storage refuses duplicates), and the server's own names (its
public host and, in host mode, its domain and every name below it) cannot be a tenant's.
A tenant's domain serves that tenant only: in path mode the `/t/{tenant}/...` routes answer
`404` on a host that is the domain (canonical or alias, of an enabled tenant or not) of another
tenant than the path names, so no tenant's pages, endpoints or cookies appear under another
tenant's origin (M22). The owner of the host is looked up for requests to `/t/{tenant}/...` on
any host but `http.public_url`'s; hosts that are no tenant's domain (an internal service name)
keep serving every tenant by path.
Keycloak has one frontend hostname per installation (`hostname`), with `hostname-strict`
deciding whether other hosts are served; here every tenant chooses, and since a realm always has
exactly one issuer, tokens work at every host of the tenant. TLS certificates and DNS for the
domains are the operator's, outside the server.
- Storage: `storage.kind = "memory" | "postgres"`; the cache (`[cache]`) wraps either.
  The in-memory storage is the default for development, behind the `memory` feature (on by
  default). Images are built without it, so they start only with PostgreSQL configured
  (OWASP ASVS 15.2.3).
  With the PostgreSQL storage the caches of several instances stay in step through
  `LISTEN/NOTIFY` unless `cache.invalidation = "local"` says otherwise
  ([m2-cache.md](m2-cache.md#several-instances), [m21-ha.md](m21-ha.md)). `[storage.encryption]` names the key
  encryption keys sealing secrets in PostgreSQL
  ([m3-crypto.md](m3-crypto.md#secrets-at-rest-m22)).
- Errors use the OAuth shape `{"error", "error_description"}`.

Prometheus metrics, OpenTelemetry and the management port came with M10.

## Outbound destinations (M22)

Realm administrators name servers the server then talks to: identity providers (discovery,
token, user info and JWK Set endpoints), clients' `jwks_uri`, back-channel logout URIs and CIBA
notification endpoints, SMTP servers and their `XOAUTH2` token endpoints, and LDAP servers.
Keycloak connects wherever they point, so a realm administrator can reach the operator's
internal network (cloud metadata at `169.254.169.254`, the database, other services) and read
what answers through error messages or a check endpoint. Here those connections go only to
public addresses (`kc_net::public`, the same classification components use,
[m24-wasm-extensions.md](m24-wasm-extensions.md)) and to the networks the operator lists:

```toml
[outbound]
# e.g. the directory and the mail relay on the operator's own network
allowed_networks = ["10.20.0.0/16", "fd00:20::/48"]
```

`0.0.0.0/0` and `::/0` allow every address. Each refusal names the host and says it
"resolves to no address the server may reach".

- HTTP: names resolve to allowed addresses only, so the client connects to an address that was
  checked (a name cannot resolve to one address when checked and to another when connected).
  Addresses in URLs are checked before the request. These requests use no proxy: a proxy would
  resolve the name itself.
- SMTP connects to the first allowed address of the host; LDAP to the first that answers. Both
  verify the server's certificate for the configured host name, not the address.
- `outbound.plaintext = "refused"` (`KC_OUTBOUND__PLAINTEXT=refused`) keeps realms from
  reaching their SMTP servers without TLS (`encryption: none`) and their directories over
  `ldap://` without StartTLS. Such settings then fail when the sender or the directory is set
  up, so a connection test reports them, and nothing goes out in the clear: no mail with its
  links, no bind password, no user's password checked by a bind. The default, `allowed`,
  leaves it to the realms, as Keycloak does (OWASP ASVS 12.3).
- Operator-configured destinations are not confined: the event webhook, the backchannel
  authentication channel, component registries and the key encryption services.
- Components keep their own setting (`components.private_networks`); realms' components never
  reach private networks.

## Provider registry

Keycloak keeps one registry of `ProviderFactory` instances per SPI. The admin console reads it
from `serverinfo` (`providers`, with each provider's operational info and configuration
properties) to offer what can be configured.

Here every extension point has a registry of its own, typed by the trait its providers
implement: flow steps (`kc_authn::Registry`), required actions, protocol and identity provider
mappers, identity provider connectors and presets, profile validators, human checks, kinds of
user federation, LDAP mappers, event listeners and sinks, health checks and realm routes. The
server builds each from its built-in providers and from `Extensions` (compiled-in extensions
and the operator's components alike).

`Extensions::catalog()` lists the ids configuration may name at each point (`ProviderCatalog`,
keyed by `ExtensionPoint`). It is built from the same registries the server runs on;
`AppState::provider_catalog()` adds the event listeners and sinks of the running event
publisher, the built-in `log` and `email` listeners and, when configured, the `webhook` sink.
`GET /v1/server-info` of the system tenant answers it as `providers`:

```json
"providers": {
  "authenticator": ["auth-cookie", "auth-otp-form", "…"],
  "protocol-mapper": ["acme-tier"],
  "user-federation": ["ldap"],
  "ldap-mapper": ["full-name", "membership", "…"]
}
```

| Keycloak | Kikkuroku |
|----------|-------------|
| SPI | extension point: a trait, and an `ExtensionPoint` in the catalog |
| `ProviderFactory` id | the `ProviderId` a provider is registered under; one registered under a built-in id replaces it |
| `serverinfo.providers` | `providers` of `GET /v1/server-info`: the ids per point, without configuration metadata |
| `componentTypes` with `ProviderConfigProperty` lists | none: typed settings in the API's OpenAPI document; a component's settings come with its schemas (m24-wasm-extensions.md) |

What configuration names by type rather than by id is not listed: the built-in protocol and
identity provider mappings, the built-in profile rules and the OpenID Connect, OAuth 2.0 and SAML
identity providers are variants of typed representations, documented in the OpenAPI document.
Components that realms install are not either, being their realms' own: the components admin
API lists them per realm.
