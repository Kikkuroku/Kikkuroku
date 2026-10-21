# keycloak-rs — roadmap

A rewrite of [Keycloak](https://github.com/keycloak/keycloak) in Rust on `tokio`, multi-tenant
from day one: a *tenant* sits above realms and every entity carries a `tenant_id`. We keep
Keycloak's concepts and behaviour, not its formats or legacy features. Reference version:
Keycloak `26.8.1`. Stage-by-stage differences: [`docs/migration`](docs/migration/README.md).

No GUI for now (no admin or account console). Browser login flows will get minimal
server-rendered pages in M7.

## Principles

| # | Principle |
|---|-----------|
| P1 | **Tenant → realm → everything else.** Every entity stores `tenant_id`; code runs with an explicit `TenantContext`/`RealmContext`; storage transactions are bound to one tenant; SQL enforces it with RLS. |
| P2 | **No backward compatibility.** No Keycloak JSON/admin-API compatibility, no deprecated or legacy features (implicit flow, password grant, adapters, ...). |
| P3 | **Functional Rust.** Immutable values, pure functions (ids/time passed in), iterator chains, `Option`/`Result` instead of sentinels, opaque error types, side effects at the edges. |
| P4 | **Types over flags.** Enums for interdependent settings, validated newtypes for names, typed settings instead of attribute bags. |
| P5 | **Executable contracts.** Storage semantics are defined once and checked by a conformance suite every backend must pass. |
| P6 | **Small modules, Rust style.** Rust API guidelines, default rustfmt, `clippy::pedantic`, docs only for contracts; rationale lives in `docs/`. |

## Crates

| Crate | Purpose | Milestone |
|-------|---------|-----------|
| `kc-model` | Entities, contexts, typed ids, validated names, realm settings | M1 ✅ |
| `kc-storage` | Storage SPI: tenant-bound transactions, repositories, conformance testkit | M1 ✅ |
| `kc-storage-memory` | Persistent-data-structure backend (tests, development) | M1 ✅ |
| `kc-core` | Effective roles, realm blueprint, tenant provisioning | M1 ✅ |
| `kc-storage-postgres` | `sqlx` backend with RLS | M2 ✅ |
| `kc-cache` | Tenant-aware read-through cache | M2 ✅ |
| `kc-crypto` | Keys, JOSE, password hashing, OTP | M3 ✅ |
| `kc-server` | Config, request context, tenant resolution, `axum` server | M4 ✅ |
| `kc-model` / `kc-storage` / `kc-core` | Sessions, single-use entries, login failures, brute force, events (no separate crates) | M5 |
| `kc-protocol-oidc` | OAuth 2.1 / OIDC endpoints, token building, typed protocol mappers | M6 |
| `kc-authn` | Flow engine, authenticators, required actions, login pages | M7 |
| `kc-admin-api` | Admin REST API (own JSON), tenant admin API | M8 |
| `kc-broker`, `kc-federation-ldap` | Brokering, LDAP federation | M10 |
| `kc-protocol-saml`, `kc-authz` | SAML 2.0, Authorization Services | M11 |

## Milestones

### M1 — Domain model & storage SPI
- [x] Tenant/realm contexts, typed ids, validated names, opaque validation errors
- [x] Realm split into setting groups; Client with typed authentication and OIDC settings;
      ClientScope, Role, Group, User, Credential (typed data), FederatedIdentity, UserConsent,
      IdentityProvider (+ mapper), Organization, AuthenticationFlow (step tree), RequiredAction,
      Component
- [x] Storage SPI: `Store`, `TenantTransaction`, `SystemTransaction`, 16 repositories, opaque
      `StorageError`
- [x] Conformance suite: 17 scenarios (isolation, transactions, uniqueness, references,
      cascades, optimistic locking)
- [x] In-memory backend on persistent data structures (`imbl` + `arc-swap`, pure transitions)
- [x] Effective roles (composites, group ancestry, default role)
- [x] Realm blueprint (built-in roles, scopes, flows, required actions) + tenant provisioning
- [x] Remaining model: organization invitations, client initial access, revoked tokens, realm
      localization texts, typed user profile configuration (22 conformance scenarios)

### M2 — PostgreSQL & caching
- [x] `kc-storage-postgres`: schema with `tenant_id` on every row, composite FKs including
      tenant and realm, cascades via FKs, JSONB for value groups, embedded migrations
- [x] RLS (`ENABLE` + `FORCE`) with `kc.tenant_id` set per transaction, REPEATABLE READ,
      savepoint per operation, SQLSTATE → `StorageError` mapping
- [x] Passes the conformance suite (testcontainers) + RLS tests
- [x] `kc-cache`: store decorator, epoch-keyed entries invalidated on commit, read-your-writes,
      no stale population from old snapshots
- [ ] Cluster invalidation (`LISTEN/NOTIFY`); until then a TTL bounds cross-process staleness

### M3 — Crypto & keys
- [x] Typed `RealmKey` aggregate + repository (memory, PostgreSQL, cache); statuses for rotation
- [x] `kc-crypto` on `aws-lc-rs`: key generation (RSA/EC/Ed25519/HMAC), JWK/JWKS with RFC 7638
      `kid`, JWS sign/verify with algorithm pinning, `KeyRing`
- [x] Argon2id password hashing with rehash detection; SHA-256 client secret hashing
- [x] TOTP/HOTP (RFC test vectors), single-use codes, provisioning URIs
- [x] Default realm keys (RS256, HS512) at provisioning
- [ ] Key material encryption at rest, X.509 certificates, key import, JWE

### M4 — Runtime & server
- [x] `kc-server` on `axum`: layered config (defaults, TOML, `KC_*` env), `tracing` (plain/JSON)
- [x] Tenant resolution (path or host) and issuer URLs; `RealmRequest` per-request context
- [x] Health endpoints, JWKS endpoint, OAuth-shaped errors, no tenant enumeration
- [x] Bootstrap of the system tenant (`master` realm, initial admin), idempotent
- [x] Purge job over all tenants, graceful shutdown; smoke-tested against PostgreSQL with RLS
- [ ] Metrics (Prometheus), OpenTelemetry, management port
- [ ] Provider registry — together with the first pluggable providers (M6/M7)

### M5 — Sessions, state & events
- [x] User/client/offline sessions with stored expiry, single-use entries, login failures
      (persistent in storage, as Keycloak 26 does by default)
- [x] Brute-force detection as a pure function
- [x] Events (login, admin) with typed kinds, storage with per-realm retention, async listeners
      dispatched after commit
- [x] Purge job: sessions, single-use entries, events
- Authentication sessions moved to M7 (shaped by the flow engine)

### M6 — OAuth 2.1 / OpenID Connect
- [ ] Discovery, JWKS, authorize (code + PKCE S256, PAR), token (code, refresh, client
      credentials, device, token exchange), userinfo, introspection, revocation, logout
- [ ] Client authentication: `client_secret_basic/post`, `private_key_jwt`, mTLS later
- [ ] Token building with client scopes and typed protocol mappers; DPoP

### M7 — Authentication flows
- [ ] Flow engine over the step tree (requirements, conditions, forms), ACR/LoA
- [ ] Authenticators (cookie, username/password, OTP, WebAuthn/passkeys, conditions, reset,
      registration), required actions, brute-force protection
- [ ] Minimal login pages (server-side templates), i18n, e-mail

### M8 — Admin API
- [ ] Own JSON representations, realm admin API, tenant admin API, admin events
- [ ] Admin authorization (realm management permissions)

### M9 — Export / import
- [ ] Realm export/import in our own format (no Keycloak JSON compatibility)

### M10 — Brokering & federation
- [ ] OIDC/social identity providers, first broker login flow, IdP mappers, account linking
- [ ] Organizations: domain redirects, auto-membership, invitations
- [ ] LDAP/AD federation

### M11 — Advanced
- [ ] SAML 2.0, Authorization Services, fine-grained admin permissions, client policies (FAPI 2.0), CIBA

### M12 — Production hardening
- [ ] Horizontal scaling, per-tenant rate limits, OpenID conformance suite in CI, container
      image, Helm chart, security review

## Open decisions

1. Administration: system tenant with an operator realm + admin realm per tenant (proposal: yes).
2. Hot session state: PostgreSQL only vs. Redis. Decided for now: sessions live in the storage
   backend (M5); a Redis backend for the session repositories can be added behind the same traits.
3. Project license (port of Apache-2.0 code: keep attribution).
