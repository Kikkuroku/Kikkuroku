# Kikkuroku - roadmap

A rewrite of [Keycloak](https://github.com/keycloak/keycloak) in Rust on `tokio`, multi-tenant
from day one: a *tenant* sits above realms and every entity carries a `tenant_id`. We keep
Keycloak's concepts and behaviour, not its formats or legacy features. Reference version:
Keycloak `26.8.2`. Stage-by-stage differences: [`docs/migration`](docs/migration/README.md).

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
| P7 | **Traits at extension points.** Authenticators, required actions, mappers, grants, IdP connectors, federation, policies: small traits in registries; I/O behind ports. |
| P8 | **Non-blocking I/O.** Network, disk and database are async on tokio; CPU-heavy work in `spawn_blocking`; external effects after commit. |
| P9 | **Named vocabulary, typed SQL.** No inline literals (parameters, claims, limits, separators live in vocabulary modules); SQL built with `sea-query`, hand-written only in migrations. |

## Crates

| Crate | Purpose | Milestone |
|-------|---------|-----------|
| `kc-model` | Entities, contexts, typed ids, validated names, realm settings | M1 ✅ |
| `kc-storage` | Storage SPI: tenant-bound transactions, repositories, conformance testkit | M1 ✅ |
| `kc-storage-memory` | Persistent-data-structure backend (tests, development) | M1 ✅ |
| `kc-core` | Effective roles, realm blueprint, tenant provisioning | M1 ✅ |
| `kc-storage-postgres` | `sqlx` backend with RLS | M2 ✅ |
| `kc-cache` | Tenant-aware read-through cache | M2 ✅ |
| `kc-crypto` | Keys, JOSE, password hashing, OTP, recovery codes, WebAuthn ceremonies | M3 ✅, M13 ✅ |
| `kc-server` | Config, request context, tenant resolution, `axum` server | M4 ✅ |
| `kc-model` / `kc-storage` / `kc-core` | Sessions, single-use entries, login failures, brute force, events (no separate crates) | M5 ✅ |
| `kc-oidc` | OAuth 2.1 / OIDC: scopes, claims, tokens, client authentication, grants, endpoints | M6 ✅ |
| `kc-authn` | Flow engine, authenticators, required actions | M7 |
| `kc-theme` | Login page templates and their message bundles | M7 |
| `kc-i18n` | Message catalogs and the template engine pages and e-mails share | M11 ✅ |
| `kc-admin-api` | Admin REST API (own JSON), tenant admin API, OpenAPI | M8 |
| `kc-openapi` | Routes registered with their OpenAPI 3.1 description, shared by the JSON APIs | M8, M12 |
| `kc-authz` | Policy core: admin permissions, later Authorization Services | M8, M20 |
| `kc-email` | Sender port, SMTP adapter, e-mail templates, outbox (action tokens live in `kc-login`) | M11 ✅ |
| `kc-account-api` | Account self-service API (own JSON), OpenAPI | M12 ✅ |
| `kc-broker` | IdP connectors, first broker login, IdP mappers | M14 |
| `kc-federation` | User federation port, provider registry, importing federated users | M16 |
| `kc-federation-ldap` | LDAP/AD federation | M16 |
| `kc-xmlsec`, `kc-saml` | Strict XML security; SAML 2.0 IdP and broker | M19 |

## Milestones

### M1 - Domain model & storage SPI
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

### M2 - PostgreSQL & caching
- [x] `kc-storage-postgres`: schema with `tenant_id` on every row, composite FKs including
      tenant and realm, cascades via FKs, JSONB for value groups, embedded migrations
- [x] RLS (`ENABLE` + `FORCE`) with `kc.tenant_id` set per transaction, REPEATABLE READ,
      savepoint per operation, SQLSTATE → `StorageError` mapping
- [x] Passes the conformance suite (testcontainers) + RLS tests
- [x] `kc-cache`: store decorator, epoch-keyed entries invalidated on commit, read-your-writes,
      no stale population from old snapshots
- [x] Cluster invalidation (`LISTEN/NOTIFY`, M21); the TTL bounds staleness of lost messages

### M3 - Crypto & keys
- [x] Typed `RealmKey` aggregate + repository (memory, PostgreSQL, cache); statuses for rotation
- [x] `kc-crypto` on `aws-lc-rs`: key generation (RSA/EC/Ed25519/HMAC), JWK/JWKS with RFC 7638
      `kid`, JWS sign/verify with algorithm pinning, `KeyRing`
- [x] Argon2id password hashing with rehash detection; SHA-256 client secret hashing
- [x] TOTP/HOTP (RFC test vectors), single-use codes, provisioning URIs
- [x] Default realm keys (RS256, HS512) at provisioning
- [x] Key material encryption at rest, X.509 certificates, key import, JWE *(X.509 certificates
      done in M17: parsing, chain validation, `x5c` on JWKs; asymmetric realm keys carry
      self-signed certificates since M19; key material sealed at rest in PostgreSQL since M22,
      with key encryption keys in files or in an OpenBao or Vault Transit engine;
      `POST /keys/imports` imports PKCS #8 keys with their certificates and HMAC secrets; JWE
      with RSA-OAEP(-256) and AES-CBC-HMAC/GCM reads encrypted request objects and encrypts ID
      tokens and user info for clients, with their dynamic registration metadata)*
- [x] Rehash on successful login: hashes with outdated Argon2 parameters are replaced
- [x] Password verifier registry (`HashVerifier`/`HashVerifiers`): Argon2id stays the only
      encoder; Keycloak's PBKDF2-SHA-256/512 hashes verify and convert for imports
- [x] Plugging in further verifiers (e.g. legacy salted SHA-256) through extension wiring (M4);
      metric of credentials per algorithm *(`Extensions::with_password_verifier`;
      `kc_password_verifications_total{algorithm}` counts checks by the stored hash's algorithm)*

### M4 - Runtime & server
- [x] `kc-server` on `axum`: layered config (defaults, TOML, `KC_*` env), `tracing` (plain/JSON)
- [x] Tenant resolution (path or host) and issuer URLs; `RealmRequest` per-request context
- [x] Health endpoints, JWKS endpoint, OAuth-shaped errors, no tenant enumeration
- [x] Bootstrap of the system tenant (`master` realm, initial admin), idempotent
- [x] Purge job over all tenants, graceful shutdown; smoke-tested against PostgreSQL with RLS
- [x] Metrics (Prometheus), OpenTelemetry, management port (M10)
- [x] Provider registry - together with the first pluggable providers (M6/M7) *(a typed
      registry per extension point, built from the built-in providers and `Extensions`;
      `Extensions::catalog()` lists the ids at each point, `GET /v1/server-info` answers it as
      `providers`)*
- [x] Extension wiring: an `Extensions` bundle passed into `kc_server::app` (event listeners,
      protocol and IdP mappers, authenticators, admin authorizer), extra realm routes with public
      tenant/realm and bearer extractors, one namespaced config section per extension

### M5 - Sessions, state & events
- [x] User/client/offline sessions with stored expiry, single-use entries, login failures
      (persistent in storage, as Keycloak 26 does by default)
- [x] Brute-force detection as a pure function
- [x] Events (login, admin) with typed kinds, storage with per-realm retention, async listeners
      dispatched after commit
- [x] Purge job: sessions, single-use entries, events
- Authentication sessions moved to M7 (shaped by the flow engine)

### M6 - OAuth 2.1 / OpenID Connect
- [x] Typed protocol mappers (`Mapping` enum, `TokenTarget`), `ClaimMapper`/`RoleMapper`
      traits, `MapperRegistry` for custom mappers
- [x] Scope resolution, role scoping, token building: access (RFC 9068), ID, refresh tokens with
      explicit `typ`; refresh token rotation state
- [x] Token endpoint as a registry of `Grant`s: authorization code (PKCE S256, offline
      sessions), refresh token, client credentials
- [x] Client authentication: `client_secret_basic/post`, `private_key_jwt` (inline or remote
      JWKS with caching and rate-limited refresh), public clients
- [x] Discovery, JWKS, introspection, revocation, userinfo; cached key rings
- Authorization endpoint, PAR, logout and CORS moved to M7
- DPoP and mTLS moved to M17; device grant and token exchange moved to M18

### Conventions from M7 on

- **Done means:** model → storage contract (trait docs + testkit) → every backend (memory,
  PostgreSQL via `sea-query`, cache) → pure core logic → HTTP → tests →
  `docs/migration/mN-*.md`, checkboxes updated in the same change.
- From M8/M9 on, new entities ship with admin endpoints, admin events and export/import in the
  same milestone; every new parser ships with a fuzz target.
- Extension points are small traits registered in the provider registry (M7); I/O sits behind
  ports (SMTP, LDAP, outbound HTTP, upstream IdPs) with async adapters and test doubles.
- Protocol vocabulary (parameters, claims, cookie names, paths, message keys, limits) lives in
  `vocabulary` modules. Outbound HTTP goes through one shared client with timeouts, size limits
  and no cross-host redirects.
- Effects that leave the process (e-mail, back-channel logout, webhooks) run after commit.

### Ordering rationale

M7-M10 produce a usable OpenID Provider: nothing is reachable without browser login (M7) and
nothing is manageable without the admin API (M8). M8's representations make export/import (M9)
cheap, and observability (M10) is small and needed before pilots and load tests. M11-M13 finish
the user lifecycle most deployments need on day one (registration, recovery, self-service,
passkeys) on top of M7's pages and M8's user management. Breadth follows demand and
dependencies: brokering (M14) before organizations (M15), which route to IdPs; the full user
profile and LDAP (M16) after both feed users in; client policies and FAPI 2.0 (M17) before the
extra grants (M18) that hook into them; SAML (M19) reuses the broker framework and M17's X.509
support; Authorization Services (M20) has the least demand. Performance and HA (M21) are
measured once the hot paths exist - its cache invalidation item is a prerequisite for any
multi-instance deployment and may be pulled forward. Hardening (M22) closes 1.0; fuzzing and
conformance suites run from M7 on.

### M7 - Browser login & SSO

Goal: browsers sign in through the realm's flows and clients get authorization codes; SSO,
step-up, consent, required actions and logout work end to end.
Needs: M5, M6. In progress: authentication sessions, flow engine, first authenticators.

**Model**
- [x] `AuthenticationSession`: validated request, flow progress, identified user, pending
      required actions, version
- [x] `UserSession`: SSO cookie binding (`SecretHash`), `authenticated_at`, achieved levels of
      authentication with times (for `max_age`, `auth_time`, step-up)
- [x] ACR ↔ level-of-authentication mapping on realm and client, client default ACR values
- [x] Typed step configuration: providers parse their config once when a flow is loaded or
      saved; unknown provider ids are rejected

**Storage**
- [x] `sea-query` foundation: `sea-query` + `sea-query-sqlx`, `#[derive(Iden)]` per table,
      `clippy.toml` `disallowed-methods` for raw `sqlx::query*` outside migrations
- [x] Port PostgreSQL repositories to `sea-query`: tenants, realms, keys, localization, components
- [x] … clients, client scopes, roles, groups, authentication flows, required actions
- [x] … users, credentials, consents, federated identities, identity providers, organizations,
      invitations
- [x] … sessions, single-use entries, login failures, events, revoked tokens, initial access
- [x] Authentication sessions: `tx.authentication_sessions()`, memory backend, cache
      pass-through, purge job
- [x] Authentication sessions on PostgreSQL: migration, RLS policy, repository, conformance
- [x] Session counts per user and per (user, client) for session limits (contract, testkit,
      backends)

**Core** (`kc-authn`, `kc-core`)
- [x] Flow engine: requirements, conditional sub-flows, alternatives, setup actions for
      unconfigured required steps
- [x] Built-ins: cookie, username-password form, OTP form, `conditional-user-configured`
- [x] Identity-first: `username-form` and `password-form`, `login_hint` pre-fill, no user
      enumeration (same page and timing for unknown users)
- [x] Conditions: user role, user attribute, client scope, credential, sub-flow executed, level
      of authentication
- [x] Allow/deny access authenticators; user session limits authenticator (deny new or end
      oldest; deferred from M5)
- [x] Brute force applied: lockout messages, permanent lockout disables the user and emits
      `UserDisabledBy*Lockout`, success resets failures, second-factor failure limit
- [x] Password policy as a pure check (length, character classes, not username/e-mail, pattern,
      history, expiry → `update-password`); hashing stays in `spawn_blocking`
- [x] User profile validation (pure): attribute changes against `UserProfileConfig` per context
      (registration, update profile, admin, account) → field errors
- [x] `SsoDecision` (pure): reuse the SSO session or re-authenticate, from `prompt`, `max_age`,
      `id_token_hint`, requested ACR and achieved levels
- [x] Step-up: `acr_values` / essential `acr` claim → required level; satisfied levels are
      skipped; `acr` claim reflects the achieved level; `unmet_authentication_requirements`
- [x] `RequiredActionProvider` trait + registry: triggers, challenge, process; order and
      enablement from the realm's `RequiredAction`s; runs between flow success and code issuance
- [x] Required actions: `update-password`, `configure-totp`
- [x] Required actions: `terms-and-conditions`, `update-profile`, `update-locale`
- [x] Required actions: `delete-credential`, `delete-account` (application-initiated only,
      role-gated)
- [x] Application-initiated actions: own request parameter runs one required action for a
      signed-in user and reports its status to the client
- [x] Consent: scopes needing consent (`consent_required`, `ConsentScreen`, stored
      `UserConsent`), `prompt=consent`, denial → `access_denied`, grant persisted
- [x] Completion: finished authentication session → user session (or SSO reuse), client
      session, authorization code in M6's format; the authentication session is deleted
- [x] Events: `Login`/`LoginError` with typed errors, `Logout`, `UpdatePassword`,
      `UpdateCredential`, `UpdateProfile`, `GrantConsent`, `RestartAuthentication`,
      `PushedAuthorizationRequest`, dispatched after commit
- [x] Provider registry: authenticators, conditions, required actions, mappers, grants and
      listeners assembled once at startup (closes the M4 open item)

**HTTP** (`kc-oidc`, `kc-server`)
- [x] Authorization request validation (pure): `response_type=code` only, exact `redirect_uri`,
      scopes, `state`, `nonce`, PKCE, `response_mode`, `prompt`, `max_age`, `login_hint`,
      `id_token_hint`, `acr_values`, `ui_locales`, `claims` (`acr` only); a bad client or
      redirect URI shows an error page, never a redirect
- [x] `GET/POST …/protocol/openid-connect/auth`: authentication session + browser cookie, run
      the flow, render or redirect; `iss` in responses (RFC 9207); `prompt=none` errors
- [x] PAR (RFC 9126): authenticated `POST …/ext/par/request`, single-use `request_uri` with
      `ParPolicy::request_uri_lifespan`, realm/client `require_par`
- [x] Login actions: `POST …/login-actions/{session}/{step}` for answers, restart and back
      navigation; a stale step re-renders the current page
- [x] CSRF: form token bound to session, step and version + `Origin`/`Sec-Fetch-Site` checks on
      every POST
- [x] Cookies: authentication-session and SSO cookies (decision 7; `__Host-` in host mode,
      `Secure`, `HttpOnly`, `SameSite=Lax`, realm path in path mode), remember-me persistence
- [x] Expired or unknown session: restart from a short-lived signed restart cookie while the
      client request is valid, else an expiry page; parallel tabs finish via SSO
- [x] Response modes: query, fragment, `form_post` (auto-submit page allowed by the CSP nonce)
- [x] ID token: `auth_time`, `acr`, `amr` from the authenticators that ran
- [x] RP-initiated logout: `GET/POST …/logout` with `id_token_hint`, `client_id`, exact
      `post_logout_redirect_uri`, `state`, `ui_locales`; confirmation page without a valid hint
- [x] Logout with a refresh token: `POST …/logout` with `refresh_token` and client
      authentication ends the token's session and tells the back-channel clients (`204`)
- [x] Back-channel logout: logout tokens (`typ=logout+jwt`, `events`, `sid`/`sub`) sent after
      commit with timeout and retry; `revoke_offline_sessions`
- [x] Front-channel logout: page with one iframe per `frontchannel_logout_url` (`iss`, `sid`),
      then redirect; third-party cookie limits documented
- [x] CORS for browser clients (token, userinfo, revocation) from `WebOrigins`, preflight, no
      wildcards (moved from M6)
- [x] Security headers on HTML from `SecurityHeaders` (CSP with nonces, `frame-ancestors`, HSTS,
      `Referrer-Policy`), `Cache-Control: no-store`
- [x] Discovery: authorization, PAR and end-session endpoints, `prompt_values_supported`,
      `acr_values_supported`, `claims_parameter_supported`, logout and `iss` capabilities

- [x] Headless login (not in Keycloak): JSON API over the login service for first-party clients
      that opt in (`headless_login`), typed challenges, `session_token` instead of cookies

**UI templates** (`kc-theme`)
- [x] `PageRenderer` port + built-in renderer (decision 4): typed view model per `Page`, base
      layout, autoescape, embedded hashed static assets *(stylesheet and WebAuthn script at
      `…/realms/{realm}/resources/{digest}/{name}`, immutable; `style-src 'self'`; Material 3
      look in cascade layers, every design value a `--kc-*` property, the colours tones of one
      `--kc-seed`)*
- [x] Layouts `split`, `centered`, `minimal`, `background`, and the realm's typed theme settings
      (layout, seed colour, logo, panel image; decision 6) in a stylesheet of the realm's,
      served by digest *(`/settings/theme`, `realm.css` in the `kc.realm` layer; logo and panel
      picture uploaded to `…/settings/theme/{logo,panel}`, stored per realm by SHA-256 and served
      from the realm's resources, sandboxed)*
- [x] Operator theme directory: components, layouts and CSS replaced file by file, reloaded
      live; `kc-server theme eject <component>` copies a built-in one to start from
      *(`theme.directory` with `templates/` and `static/`, read again every
      `theme.reload_interval_secs`, the last good theme kept; `kc-server theme list` and
      `theme eject <path>…`)*
- [x] Pages: login, identity-first username and password, OTP with credential choice, configure
      TOTP (server-side QR code as SVG)
- [x] Pages: update password, update profile, terms, consent, logout confirmation, error/info,
      "try another way"
- [x] i18n: catalogs (English + one more locale), pure locale resolution (picked locale → user
      locale → `ui_locales` → cookie → `Accept-Language` → realm default, as in Keycloak),
      `LocalizedTexts` overrides, locale switcher
- [x] No-JS baseline and accessibility: labels, `autocomplete` tokens (`username`,
      `current-password`, `one-time-code`, `new-password`)

**Tests**
- [x] End-to-end browser tests (cookie-jar client): code + PKCE, SSO across clients, `prompt`,
      `max_age`, step-up, consent, required actions, CSRF rejection, restart, logout variants
- [x] Property tests: request validation, redirect URI matching, locale resolution
- [x] Fuzz targets (`cargo-fuzz`): authorization requests, form bodies, cookies
- [ ] OpenID conformance suite in CI: Basic OP, Config OP, Form Post OP, RP-Initiated Logout,
      Back-Channel Logout

**Docs**
- [x] `docs/migration/m7-browser-login.md` (sessions vs root sessions/tabs, cookies, required
      actions, consent, logout, not ported); README example

### M8 - Admin API

Goal: everything configurable through a versioned, documented JSON API, with admin
authorization, admin events and tenant management for operators.
Needs: M6 (tokens; service accounts work from day one), M7 (human admins sign in).

**Model / storage**
- [x] Blueprint (decision 8): built-in `realm-management` client with typed admin roles
      (`view-*`, `manage-*`, `query-*`, `impersonation`, composite `realm-admin`); tenant and
      operator roles, identity provider roles
- [x] Admin permissions (FGAP v2 style): resource type (users, groups, clients, roles), optional
      resource set, scopes, policies - model, contract, testkit, backends (also organizations,
      explicit effects; admin API at `/policies` and `/permissions`)
- [x] Keyset pagination for users, events, sessions (contract, testkit, backends) (decision 9)
- [x] Versions on configuration aggregates for `ETag`/`If-Match`, if decision 9 says so
      (fingerprints of the representations, checked in the writing transaction)
- [x] User queries for admin: by role, by group (with subgroups), by IdP link, counts

**Core** (`kc-authz`, `kc-admin-api`)
- [x] `kc-authz` policy core: `Policy` trait, user/role/group/client/aggregate policies,
      affirmative/unanimous/consensus strategies - built for reuse by M20 (also time policies
      and negative logic)
- [x] `AdminAuthorizer` (pure): effective admin roles + permissions, target tenant/realm,
      operation → decision; tenant admins from the admin realm, operators from the system tenant
      (`PermissionAuthorizer`: roles first, then fine-grained permissions on single users,
      groups, clients and organizations; escalation-prone operations stay role-only)
- [x] Permission-filtered listings (e.g. users visible through managed groups) - user queries
      for `query-users` admins; offset listings of users, groups and clients keep needing view roles
- [x] Admin events for every mutation (operation, resource path, optional representation,
      caller realm/client/user/IP) in the mutating transaction

**HTTP**
- [x] `kc-admin-api` crate: router under `…/admin/v1`, both tenancy modes, path vocabulary
- [x] Admin access out of the box: built-in public `admin-cli` (device grant) in every realm;
      bootstrap service account (`admin_client_id`/`admin_client_secret`) with `realm-admin`
- [x] Browser admin UIs: built-in public `admin-ui` in every admin realm (code + PKCE, headless
      login), redirect URIs from `admin.ui`, CORS on the admin API for their origins only
- [x] Authentication: bearer access tokens of the admin realm with the `admin-api` audience,
      verified against cached key rings
- [x] Representations: own JSON DTOs, validated into model values, `deny_unknown_fields`,
      write-only secrets
- [x] Moving credentials in: chosen client secrets (write-only, at least 32 characters) and
      password hash import (`PUT /users/{id}/password-hash`, PHC hashes a verifier takes)
- [x] Errors: RFC 9457 problem details with typed kinds and field errors
- [x] Pagination and filters: opaque cursors for events, sessions and user queries, offsets
      (`first`/`max`, limit 1000, `next`) for configuration listings
- [x] OpenAPI 3.1 (decision 10) served at `…/admin/v1/openapi.json`, generated from the route
      table - optional (`admin.openapi`), with Swagger UI behind `admin.swagger_ui`
- [x] Realms: create (blueprint + default keys), read, update per setting group, delete - on
      tenant-scoped requests (`Scope` for realms and tenants)
- [x] Admin events for tenant-level changes (realm creation and deletion)
- [x] Clients: CRUD, secret rotation (shown once), service account, scope bindings, scope
      mappings, typed protocol mappers; client initial access tokens
- [x] Client scopes: CRUD, mappers, realm default and optional scopes
- [x] Roles: realm and client roles, composites, users and groups holding a role
- [x] Groups: tree CRUD, move, paged children, members, role mappings
- [x] Users: CRUD with user profile validation, search, count, groups, role mappings
      (direct/effective), required actions
- [x] User credentials: metadata, delete (one or every one of a kind), labels, set (temporary)
      password, reset OTP; brute-force status and unlock per user and realm
- [x] Sessions and consents: list, end user sessions (with back-channel logout), revoke all
      (`revoked_before`), offline sessions, revoke consents
- [x] Authentication: flows CRUD validated against the registry, copy, bindings, required
      actions (enable, order, config), provider descriptions (ids and kinds; configuration
      descriptions are open)
- [x] Keys: public parts, generate, rotate, disable, delete
- [x] Events: query login events (kind, client, user, time range) and admin events (operation,
      resource, actor, time range) behind `view-events`, event settings; no IP filter
- [x] Localization texts per locale; server info for operators (providers, algorithms)
- [x] Tenant API (operators): create, suspend, delete with full purge, list; custom domains
      (host → tenant)
- [x] Bootstrap: tenant provisioning creates the admin realm and the first tenant admin
      (decision 1), idempotent

**Tests / docs**
- [x] Authorization matrix: every endpoint × role → expected status; cross-tenant and
      cross-realm ids answer 404
- [x] Responses validated against the generated OpenAPI in integration tests
- [x] `docs/migration/m8-admin-api.md` (resource map, FGAP differences)
- [x] `realm-admin` composite includes `impersonation`, `view-events`/`manage-events` and the
      `query-*` roles (declared; they grant nothing until their endpoints and FGAP land)
- [x] Structured password policy violations (message key + parameters) when setting passwords
- [x] Validate-only `POST …/users/{id}/password/validate`, authorised like setting the password
      before the lookup (no account-existence oracle)
- [x] Password `history` and `expire_after` enforced (`kc_core::change_password`,
      `PasswordHistory` credential, `update-password` on login after expiry)
- [x] Credential metadata, a client's service-account user, group paths in memberships and
      lookup by path
- [x] Users holding a role (realm and client roles) and attribute search (`q=name:value`)
- [x] User profile configuration (`/settings/user-profile`) and per-user metadata
      (`/users/{id}/profile`)
- [x] Subtree admin delegation: resource set `Subtree(GroupId)` bound by id, `AdminTarget` with
      the addressed group or user, `GroupRepository::ancestors` (contract, testkit, backends),
      escalation guards (no granting roles the actor lacks, moves need both subtrees, membership
      changes only inside), escalation test matrix
- [x] Role supervision: a typed relation between roles of a realm (stored by id, not as role
      attributes); an actor's supervised set is the union over its effective roles; granting or
      revoking a role needs it in that set, and managing a user needs every role the user holds
      in it (no touching peers or superiors); combined with subtree delegation by AND; listings
      filtered the same way; only realm admins edit supervision; admin API to read and change
      it; escalation tests (no self-elevation, no unsupervised grants); supervision is
      transitive
- [x] Subgroup attribute inheritance on create, opt-in per realm, also for organization groups
- [x] Rich user queries: typed role (effective/direct), credential, federation, group-subtree and
      organization filters; `POST …/users/query` and `/count` with keyset cursors and strict
      limits (over-broad queries answer 400)
- [x] OpenAPI shaped for client generation: one error schema per endpoint, no `anyOf` and
      `oneOf` only for unions (with a `discriminator` when tagged by a member), closed enums,
      explicit absent-vs-null, spec per enabled Cargo features

### M9 - Export / import

Goal: realms and tenants move between installations and live in git as declarative files in
our own format.
Needs: M8 (representations).

- [x] Format: versioned YAML/JSON document per realm on M8's representations; references by
      natural keys (client id, role name, group path, scope name), never internal ids
- [x] JSON Schema generated from the types (`schemars`), published with the docs
- [x] Export: configuration, optionally users (credential hashes, consents, links, memberships)
      streamed in pages; secrets excluded unless explicitly requested
- [x] Import planning (pure): parse → resolve references → plan of creates/updates/deletes;
      dry run prints the plan
- [x] Import apply: configuration in one transaction, users in batches; strategies fail / skip /
      overwrite, optional prune (converge to the document)
- [x] Startup import directory (idempotent) and `kc-server export|import` subcommands
- [x] Admin endpoints: realm export, partial import with strategy
- [x] Tenant export/import (all realms) for moving tenants between clusters
- [x] Tests: round trip (export → import into empty realm → equal export), blueprint import;
      fuzz target for the importer
- [x] `docs/migration/m9-export-import.md`

### M10 - Observability & operations

Goal: operators see what every instance does - metrics, traces, health - on a separate
management port (closes the M4 open item).
Needs: M7; M8 for admin metrics. In progress: management listener, metrics and request traces
are in place.

- [x] Management listener (`management.bind`, default port 9000): health and metrics move
      there; `management.health_on_public_port` keeps health on the public port
- [x] Health: liveness, readiness (storage, migrations, key rings), startup; `HealthCheck` trait
      for later dependencies (SMTP, LDAP)
- [x] Metrics (decision 17): HTTP (route template, status class, latency), cache (hits, misses),
      purge runs
- [x] Metrics: storage (latency, pool, retries), cache evictions
- [x] Metrics: token endpoint, introspection, revocation and userinfo calls as login events by
      kind and error; tokens issued per grant type
- [x] Metrics: browser login and admin event counters, lockouts; tenant/realm labels opt-in
- [x] OpenTelemetry tracing: request spans (method, route, status, latency, tenant, realm), OTLP
      export behind the `otel` feature (`telemetry.otlp_endpoint`)
- [x] OpenTelemetry tracing: W3C trace context in and out (JWKS fetch, back-channel logout),
      storage spans with tenant/realm attributes, sampling config *(storage spans of the
      PostgreSQL backend carry the tenant; the realm is on the request span they belong to)*
- [x] Logs: trace and request ids in JSON logs; redaction of tokens, passwords and codes
      enforced by types and tested
- [x] Event sinks: log listener and HTTP webhook sink (signed payloads, retries, after commit)
- [x] Graceful shutdown: readiness flips first, configurable drain delay
- [x] `docs/migration/m10-observability.md` (metric names vs Keycloak's)
- [x] Event outbox and `EventSink` port: retryable/permanent errors, at-least-once delivery with
      the event id as idempotency key, versioned payload with tenant, realm and admin actor; Kafka
      through an example component over the Kafka REST API (M24) instead of a producer in the
      server (record key `tenant/realm`, optional topic per tenant; `acks=all` and
      idempotence are the proxy's producer settings); never blocks startup; outbox lag metric
      *(outbox, `EventSink`, versioned payload, webhook sink and lag metric done; Kafka as the
      example component `kafka_events`, M24)*

### M11 - E-mail, registration & credential recovery

Goal: users self-register, verify their e-mail and recover credentials through signed,
single-use e-mail links.
Needs: M7; M8 for admin-triggered e-mails.

**Model / storage**
- [x] E-mail outbox (decision 11): rendered message, attempts, next attempt - model, contract,
      testkit, backends
- [x] Action tokens: typed claims per kind (verify e-mail, reset credentials, execute actions,
      update e-mail, organization invite, IdP e-mail verification), realm HS512 signature,
      single use via `SingleUseEntry`, lifespans per kind in realm settings
- [x] `SmtpAuth` gains OAuth 2.0 (XOAUTH2) next to password

**Core**
- [x] `EmailSender` port; SMTP adapter on `lettre` (tokio, rustls): TLS modes from
      `SmtpEncryption`, timeouts, test-connection operation
- [x] Outbox job: back-off, attempt limit, failure event, per-tenant concurrency limit
- [x] E-mail templates (HTML + text) per kind, user locale, shared engine and catalogs with M7
- [x] `ActionTokenHandler` trait + registry; handlers resume or start an authentication session
      (`ActionKind` + `ActionTokens`)
- [x] `verify-email` required action: send, throttled resend, verify; `SendVerifyEmail`,
      `VerifyEmail` events
- [x] Reset-credentials flow: choose user by username or e-mail without enumeration, e-mail
      link, reset password and reset OTP authenticators; `SendResetPassword`, `ResetPassword`
- [x] `update-email` required action with verification of the new address
- [x] Registration flow: user creation with profile validation, password policy, terms,
      e-mail as username, duplicate checks, `prompt=create`; `Register` event
- [x] Bot protection port (`HumanCheck` trait) on registration and reset; no vendor built in
- [x] E-mail event listener: notify users of failed logins and credential changes (opt-in)

**HTTP / UI**
- [x] Action token endpoint `…/login-actions/action-token` (confirmation in other browsers)
- [x] Registration and credential reset entry points `…/login-actions/{registration,
      reset-credentials}`; e-mails queued in the outbox with the request
- [x] Admin: execute-actions e-mail for a user, SMTP test, resend verification
- [x] Pages: registration, choose user, "check your e-mail", verify-email, update-email, expired
      link

**Tests / docs**
- [x] Tests with a capturing `EmailSender`; SMTP adapter against a Mailpit container
- [x] `docs/migration/m11-email.md`

### M12 - Account API

Goal: users manage their own profile, credentials, sessions and consents through a JSON API
(no account console).
Needs: M7 (tokens, application-initiated actions), M11 (e-mail change). M13-M15 add their own
account endpoints.

- [x] Blueprint: `account` client, audience and typed roles (`manage-account`, `view-profile`,
      `delete-account`)
- [x] Router under `…/account/v1`: bearer tokens with the `account` audience, CORS, OpenAPI
- [x] Step-up challenges (RFC 9470) for sensitive operations: recent authentication or minimum
      level → `insufficient_user_authentication`
- [x] Profile: read with attribute metadata visible to the user, update with field errors
- [x] Credentials: list by kind, delete, set-up links via application-initiated actions
- [x] Sessions and devices: list (IP, parsed user agent, clients), end one or all others
- [x] Applications: clients with granted scopes, consents and offline access; revoke
- [x] Account deletion (role-gated, step-up)
- [x] Tests and `docs/migration/m12-account-api.md`

### M13 - WebAuthn, passkeys & recovery codes

Goal: phishing-resistant sign-in with passkeys and security keys, recovery codes as backup.
Needs: M7; M12 for credential management.

- [x] WebAuthn implementation (decision 12) behind a port; policy from `WebAuthnPolicy`
      (attestation, user verification, AAGUID allow-list, algorithms)
- [x] `WebAuthnCredential` fields for sign count, transports, backup state; lookup by credential
      id (contract, testkit, backends) *(credential ids are unique per realm; passkeys still
      find their user by the user handle)*
- [x] Registration: `webauthn-register` and `webauthn-register-passwordless` required actions,
      challenge in the authentication session
- [x] Authentication: `webauthn-authenticator` (second factor) and `webauthn-passwordless`
      (discoverable), sign-count regression handling
- [x] Passkeys conditional UI on the username form; blueprint browser flow updated *(the
      username forms take passkeys when the realm enables them; the browser flow's 2FA
      sub-flow skips second factors after a passkey through `conditional-credential`)*
- [x] One static script for `navigator.credentials` (CSP nonce); everything else stays no-JS
- [x] Recovery codes: `configure-recovery-codes` required action (shown once), authenticator,
      low-count warning, regeneration *(running the action again regenerates; the warning is
      in the account API's credential list)*
- [x] Credential selection ("try another way") across OTP, WebAuthn and recovery codes
- [x] Account API: list, rename, delete passkeys and security keys
- [x] Tests with a software authenticator (register + login); fuzz CBOR/COSE parsing
- [x] `docs/migration/m13-webauthn.md`

### M14 - Identity brokering (OIDC & OAuth 2.0)

Goal: users sign in through external OpenID Providers and OAuth 2.0 social providers, with
first broker login, account linking and IdP mappers. SAML IdPs follow in M19.
Needs: M7, M8, M11 (e-mail verification for linking), M12 (linked accounts).

**Model / storage**
- [x] Typed IdP configuration replacing the config map (M1 deferred): OIDC kind, client
      authentication to the IdP, PKCE, scopes
- [x] … OAuth 2.0 kind, prompt pass-through
- [x] Typed IdP mappers replacing their config map: hardcoded role/attribute,
      claim → attribute/role; sync modes
- [x] … hardcoded group/session note, claim → group (+ JSON matching), username template
- [x] Stored brokered tokens (optional per IdP), encrypted at rest (needs the M3 encryption item)

**Core** (`kc-broker`)
- [x] `IdentityProviderConnector` trait + registry: start login, callback, identity (logout:
      see brokered logout)
- [x] OIDC connector: discovery import, state/nonce/PKCE bound to the authentication session,
      code exchange, ID token validation (reusing `JwksResolver`), userinfo, RFC 9207 `iss` check
- [x] OAuth 2.0 connector: userinfo with typed claim paths; presets as data (GitHub, GitLab,
      Google, Microsoft, Apple, Facebook, LinkedIn), in a registry extensions add to
- [x] `IdpMapper` trait; mappers applied on first login and per sync mode on later logins
- [x] First broker login decisions: create if unique, detect existing user, link after
      re-authentication (password + conditional OTP)
- [x] First broker login as a configurable flow (blueprint): review profile, confirm-link page,
      verify by e-mail
- [x] Trusted e-mail auto-linking (only with the IdP's `email_verified`)
- [x] Post-broker-login flow
- [x] Linking via the `idp-link` application-initiated action; unlinking (admin API; users
      themselves through the account API, M12)

**HTTP / UI**
- [x] `…/broker/{alias}/endpoint`; IdP hint parameter; IdP redirector authenticator
- [x] `…/broker/{alias}/login` (login page buttons)
- [x] Brokered logout: RP-initiated logout at the IdP; upstream back-channel logout ends linked
      sessions (`BrokerSession`)
- [x] Token retrieval endpoint for stored brokered tokens (per-client allow-list, as
      Keycloak's Identity Brokering API V2)
- [x] Admin: IdPs, mappers, federated identities; account: linked accounts; export/import
- [x] Login page: IdP buttons by `LoginVisibility`

**Tests / docs**
- [x] End to end with a second tenant of our own server as upstream OP: first login, link,
      logout
- [x] `docs/migration/m14-brokering.md`
- [x] Brokering hardening: extra token request parameters per provider (reserved OAuth names
      rejected), IdP mappers may not grant `realm-management` roles unless the provider allows it,
      ownership-scoped revocation (implies sync mode Force), `GroupName` rejects Unicode format
      characters and NBSP, `MappedUser` carries groups, async custom IdP mappers

### M15 - Organizations

Goal: B2B realms with members, invitations, domain-based IdP routing and organization claims.
Needs: M14 (IdP routing), M11 (invitation e-mail), M8. In progress: extras.

- [x] Admin API: organizations, domains (verified flag), members (managed/unmanaged), linked
      IdPs (domain, redirect on e-mail match), organization groups, export/import
- [x] Organization admin roles (`view-`/`manage-organizations`) and organization admins:
      members appointed `view` or `manage` administer their own organization with tokens of the
      realm (groups, group members, removing members, appointing admins)
- [x] Invitations: create, resend, revoke, list by status; `org-invite` action token; accepting
      registers or links the user and adds membership
- [x] Organization authenticator (identity-first): resolve by e-mail domain or requested
      organization, redirect to the linked IdP, show only the organization's IdPs
- [x] Brokered logins through an organization IdP add membership; managed member lifecycle
- [x] `organization` scope forms (`organization`, `organization:<alias>`, `organization:*`),
      selection page for several memberships, `organization` claim mapper (+ group membership)
- [x] Member e-mail domain validation in the user profile
- [x] Account API: my organizations; organization membership events
- [x] Tests and `docs/migration/m15-organizations.md`
- [x] Organization extras: home IdP routing options (local credentials, single linked IdP, user
      attribute, excluded logins; verified domains only), organization attribute condition,
      branding resolved from the organization over the client, membership events,
      `CustomMapper::needs()`; open decision on a typed organization hierarchy
      *(`CustomMapper::needs()`, membership events, the organization attribute condition and
      the routing options done; hierarchy decided: flat, see open decision 20; branding: typed
      organization themes over the realm's with their own images, administered by
      `/organizations/{id}/theme` and shown at logins for the organization)*

### M16 - User profile & LDAP federation

Goal: the declarative user profile applies everywhere, and users and groups can come from
LDAP/AD directories.
Needs: M8, M11, M12; M7's validation engine.

**User profile**
- [x] Attribute groups and annotations (input types, hints) driving form rendering *(multi-valued
      inputs open)*
- [x] Scope-dependent attributes and the `verify-profile` required action
- [x] `UnmanagedAttributes` policies enforced in admin and account APIs
- [x] `Validator` trait for `Validation::Custom`; username homograph (IDN) check *(done in M7:
      `CustomValidator`, `ValidatorRegistry`; registered by extensions and used everywhere since
      M16)*
- [x] Admin API: profile configuration with consistency checks

**LDAP** (`kc-federation-ldap`)
- [x] Client on `ldap3` (tokio, rustls): pool, StartTLS/LDAPS, bind `Secret`, timeouts, paged
      search *(`kc_model::LdapConnection`, the `Directory` port and `LdapDirectory`; several URLs
      tried in order; typed RFC 4515 filters; tests on an OpenLDAP container)*
- [x] `UserFederation` trait + registry; typed provider config in its `Component` (M1 deferred)
      *(`kc-federation`: `UserFederation`, `Federations`; typed `ComponentConfig` with
      `LdapFederation`, `FederationLink` of imported users)*
- [x] Import mode (decision 14): users mirrored with a federated origin, refreshed on login,
      password check by bind; read-only, writable and unsynced edit modes
- [x] Mappers: attribute, full name, hardcoded attribute/role/group, group (nested, `member` or
      `memberOf`), role, AD account controls *(attribute, full name, hardcoded attribute, role
      and group, membership translation from `memberOf` or group entries (by DN or attribute,
      AD transitive nesting) and AD account controls (disabled accounts) done, with
      provider-owned grants and `MapperKind` for extensions; AD bind refusals (expired,
      reset, disabled, locked) and `pwdLastSet` done)*
- [x] Sync jobs: full and changed users per provider, cancellable, single runner (M21's job
      lock or an advisory lock) *(`Federations::sync`, `FederationSyncJob`; single runner by a
      single-use claim expiring with the period)*
- [x] Writable mode: create and update users, password changes, group membership *(profile
      updates, password changes, creating and deleting entries, expired AD passwords,
      `pwdLastSet`, and role and group memberships written to group entries)*
- [x] Admin: test connection and authentication, trigger sync, remove or unlink imported users
      *(provider and mapper CRUD with typed representations, connection checks of saved and
      unsaved settings, sync triggers, removal and unlinking)*
- [x] Tests against an OpenLDAP container *(`osixia/openldap` per test: client, TLS, import,
      mappers, memberships from both sources, writes, entries and membership writes)*
- [x] `docs/migration/m16-user-profile-ldap.md`
- [x] Membership mapper name translation: exact table, anchored pattern + template; realm role,
      client role or group as target *(`LdapMembership`: ordered exact and pattern rules, user
      attributes as a fourth target, all or the first rule's translation)*

### M17 - Client registration, client policies & FAPI 2.0

Goal: clients register themselves (RFC 7591/7592) under realm policies, and FAPI 2.0 clients
are fully supported (PAR, sender-constrained tokens, signed requests and responses).
Needs: M7 (PAR), M8 (client representations, initial access tokens).

**Registration**
- [x] RFC 7591 endpoint with initial access token or anonymous (policy-controlled); returns
      client secret (shown once) and a hashed registration access token
- [x] RFC 7592 read/update/delete; registration access token rotated on update
- [x] `RegistrationPolicy` trait: trusted hosts, allowed scopes and mappers, client limit,
      consent required - separate anonymous and authenticated sets *(mapper policy not
      needed: registrations create no mappers)*

**Client policies**
- [x] Model: client policies (conditions + profiles) and profiles (executors) as typed enums,
      realm-scoped storage, admin API, export/import *(no export/import, like the other setting
      groups)*
- [x] Engine: `PolicyCondition`/`PolicyExecutor` traits on typed events (register, update,
      authorize, PAR, token, refresh, logout) *(refreshes as token requests with their grant;
      logout as RP-initiated logout requests naming a client; also revocation, which logout
      with a refresh token counts as)*
- [x] Conditions: client access type, roles, scopes, grant type, ACR, updater source, any client
- [x] Executors: PKCE, client authenticator, redirect URIs, response type/mode, signing
      algorithms, holder-of-key, DPoP, PAR, consent, full scope disabled, secret rotation
      *(also request objects, secure logout and confidential client; response modes through
      signed responses, no response type executor: `code` is the only response type)*
- [x] Built-in profiles: `fapi-2-security-profile`, `fapi-2-message-signing`, `oauth-2-1`
      *(also the DPoP variants `fapi-2-dpop-security-profile` and `fapi-2-dpop-message-signing`,
      and `oauth-2-1-for-public-client`; mutual TLS allowed beside `private_key_jwt`)*

**Protocol**
- [x] JAR (RFC 9101): signed request objects by value and through PAR; no remote
      `request_uri` fetching
- [x] JARM: `jwt`, `query.jwt`, `fragment.jwt`, `form_post.jwt` response modes
- [x] DPoP (RFC 9449, moved from M6): proof checks (`htm`, `htu`, `iat`, single-use `jti`,
      nonces), `cnf.jkt` tokens, DPoP-bound refresh tokens for public clients, `dpop_jkt` in PAR
      *(no server nonces, as in Keycloak; the admin and account APIs refuse bound tokens)*
- [x] X.509 in `kc-crypto`: parsing, chain validation, `x5c` (part of the M3 open item)
- [x] mTLS (RFC 8705, moved from M6): certificate from rustls client auth or a trusted-proxy
      header, `tls_client_auth`, `self_signed_tls_client_auth`, `cnf.x5t#S256` tokens
      *(trusted-proxy headers; the server terminates no TLS itself)*
- [x] X.509 client-certificate user authenticator (browser)

**Tests / docs**
- [ ] OpenID conformance: FAPI 2.0 Security Profile, Message Signing, DCR plans in CI
- [x] `docs/migration/m17-registration-policies.md`

### M18 - Additional grants

Goal: device, CIBA, token exchange and assertion grants, plus resource indicators.
Needs: M7 (verification pages), M17 (client policies hook into grants), M14 (external tokens).

- [x] Device authorization grant (RFC 8628, moved from M6): device endpoint, user code
      alphabet/length constants, verification page, polling and `slow_down`, consent, events
- [x] CIBA poll mode: backchannel authentication endpoint, hints, `AuthenticationChannel` port,
      approval callback; `CibaPolicy`
      *(`login_hint` only; no signed authentication requests; HTTP channel with an opaque
      single-use callback token)*
- [x] CIBA ping mode: per-client delivery mode and notification endpoint, `ClientNotifier`
      port, pings after the decision over the back-channel HTTP notifier
      *(pings retried with backoff; the endpoint is required up front)*
- [x] Token exchange (RFC 8693, moved from M6): access token → token for another audience,
      scope narrowing, optional refresh token, per-client allowed audiences, `act` delegation
      *(internal exchange; delegation as in Keycloak 26.8: `delegation:user`/`delegation:client`
      scopes consented at every login, FGAP `delegate`, `may_act`, `actor_token` → `act`)*
- [x] Impersonation as token exchange with `act`, gated by the `impersonation` admin role
- [x] JWT bearer assertion grant (RFC 7523) from trusted IdPs (M14): providers accept assertions
      (lifetime, replay, algorithm, token expiry), clients list the providers, single-use `jti`,
      tokens in a session of their own that expires with them, no refresh token
- [x] Resource indicators (RFC 8707): `resource` → audience restriction, allowed resources per
      client
- [x] Introspection enrichment for lightweight tokens (moved from M6 deferred)
      *(every access token's response is rebuilt from mappers targeting introspection)*
- [x] Tests and `docs/migration/m18-grants.md`
- [x] Impersonation exchange details: `requested_subject`, typed `UserSession.impersonated_by`, a
      new impersonation revokes the previous one, targeting oneself stops it, unknown and
      forbidden targets answer alike
- [x] Impersonation sessions end with the actor's session
- [x] Impersonation links from the admin API: a single-use link that opens a client signed in as
      the user, also for administrators of the tenant's and the system's admin realms

### M19 - SAML 2.0

Goal: SAML 2.0 identity provider for service providers, and brokering to SAML IdPs.
Needs: M7, M8, M14 (connector framework), M17 (X.509).

- [x] `kc-xmlsec` (decision 13): strict XML parsing (no DTDs or entities, size and depth limits),
      exclusive canonicalization
- [x] XML signatures: enveloped sign/verify with RSA-SHA256/512 and ECDSA, SHA-1 rejected,
      signature-wrapping defences (verify exactly the element consumed)
      *(also RSA-PSS and Ed25519; SHA-384 and SHA-512 digests)*
- [x] XML encryption of assertions: AES-GCM with RSA-OAEP *(element encryption and decryption
      in `kc-xmlsec`; realm RSA-OAEP encryption keys, see M3)*
- [x] Model: `ClientProtocol::Saml` with typed settings (entity id, ACS/SLO endpoints per
      binding, name ID format, signing and encryption requirements, certificates); typed SAML
      mappers (user field/attribute, roles, groups, hardcoded, organization)
      *(also session notes; mappers are `Mapping::SamlAttribute` with the `SamlAssertion`
      target)*
- [x] IdP metadata endpoint; SP metadata import into client settings (admin API)
      *(`/protocol/saml/descriptor`; `POST …/clients/saml-metadata` describes the client without
      storing it)*
- [x] Web Browser SSO: AuthnRequest over HTTP-Redirect and HTTP-POST, signed responses and
      assertions, name ID formats (persistent pairwise, transient, e-mail, username),
      `RelayState`, `ForceAuthn`/`IsPassive` ↔ `prompt`, `RequestedAuthnContext` ↔ levels
      *(cross-site HTTP-POST requests do not carry the `SameSite=Lax` SSO cookie)*
- [x] IdP-initiated SSO (opt-in per client)
- [x] Single logout over front-channel bindings across SAML and OIDC sessions
      *(providers start logouts over HTTP-Redirect and HTTP-POST; providers are told in the
      logout page's iframes over HTTP-Redirect, those with only an HTTP-POST logout endpoint are
      not; no SOAP)*
- [x] SAML broker connector: signed AuthnRequests, assertion checks (audience, recipient, time,
      `InResponseTo` single use), attribute mappers, SLO with the IdP
      *(provider configuration: `IdentityProviderConfig::Saml`, admin API, storage; attributes
      are claims for the generic claim mappers; SLO both ways over front-channel bindings;
      SP metadata at `…/broker/{alias}/endpoint/descriptor`; encrypted assertions decrypted
      with the realm's RSA-OAEP keys)*
- [x] Interop tests against a reference SP and IdP container; fuzz every XML entry point;
      signature-wrapping corpus
      *(fuzz harnesses for XML, both bindings, broker responses, provider logout requests and
      SP metadata; XSW1-XSW8 corpus against the broker's response checks; SimpleSAMLphp as
      identity and service provider: SSO both ways, signed requests, SP-initiated logout)*
- [x] `docs/migration/m19-saml.md`

### M20 - Authorization Services (reduced)

Decision: in scope, but late and reduced. Policy-based permissions for resource servers are
ported; UMA 2.0 user-managed access is not (see below). Built on M8's `kc-authz` core.
Goal: clients act as resource servers and ask for permission decisions over their resources.
Needs: M8.

- [x] Model: resource server settings on a client (enforcement mode, decision strategy),
      resources, scopes, permissions (resource- and scope-based) - contract, testkit, backends
      *(policies owned by the realm or by one resource server; postgres keeps the server's
      policies apart)*
- [x] Policies: client scope, time, organization, claim pattern, on top of M8's built-ins
      *(client scope and claim rules for resource servers only; organizations also for admin
      permissions)*
- [x] Pure evaluation: identity + requested permissions → decisions with reasons
      *(`kc_authz::protection`)*
- [x] Token endpoint: `uma-ticket` grant with `permission`, `response_mode=decision|permissions`,
      RPT with granted permissions *(no tickets; `subject_token` or the service account;
      nothing granted answers 403 `request_denied`)*
- [x] Resource registration endpoint for resource servers (service accounts, no user-owned
      resources) *(`/authz/protection/resource_set`; missing scopes are created)*
- [x] Admin API: resources, scopes, policies, permissions, evaluation as a given user;
      export/import *(a client's authorization travels with it in realm documents)*
- [x] Tests and `docs/migration/m20-authorization.md` *(storage conformance, pure evaluation
      with property tests, grant, registration, admin API and transfer tests, an HTTP journey from
      resource registration to a requesting party token)*

### M21 - Performance & high availability

Goal: several stateless instances behind a load balancer share one store with bounded
staleness, measured capacity and per-tenant fairness.
Needs: M10; ideally M7-M13 in place.

- [x] Cross-instance cache invalidation (closes the M2 open item, decision 15): `InvalidationBus`
      trait, PostgreSQL `LISTEN/NOTIFY` publishing epochs after commit, full flush on reconnect
- [x] Key ring and JWKS caches invalidated through the same bus *(key rings and LDAP
      connections are rebuilt from what they read through the cache; fetched JWKS of clients
      and providers are external documents with their own TTL; the PostgreSQL storage now
      follows the bus by default)*
- [x] Single-runner jobs (purge, outbox, LDAP sync, key rotation): `JobLock` trait, advisory-lock
      leases on PostgreSQL *(job leases in the storage contract instead of advisory locks, see
      m21-ha.md: purge on one instance at a time, released on shutdown; outboxes claim batches
      with `FOR UPDATE SKIP LOCKED`, so instances take different entries; LDAP syncs claim each
      provider and period; key rotation has no job yet)*
- [x] Load tests (k6 or `goose`): browser login, refresh, client credentials, introspection,
      admin search; tenant mixes (many small vs few large); regression thresholds *(`load/`:
      goose scenarios with UMA decisions too, tenants seeded through the import, p95 and
      failure thresholds, results as JSON and CSV)*
- [ ] Nightly load test runs against the thresholds (with CI)
- [x] Comparison with Keycloak under the same load *(`load/keycloak.sh`, `KC_LOAD_SERVER=keycloak`;
      m21-ha.md: Keycloak answers more requests per second with a fraction of the statements,
      Kikkuroku spends less CPU of its own)*
- [x] Users with their role and group mappings cached and invalidated through the bus; revoked
      tokens in memory; tenant transactions opened only on a cache miss; a default pool sized for
      the expected concurrency (from the Keycloak comparison) *(m21-ha.md "Closing the gap":
      faster than Keycloak in every scenario, about four times in the mixed workload)*
- [x] Profiling of hot paths (token endpoint, login POST); Argon2 concurrency limit in front of
      the blocking pool *(the limit is done: `kc_core::password_work`, `password_hashing.concurrency`,
      `kc_password_hashes`; profiled with the load tests, see m21-ha.md: no lookups of empty id
      sets, the tenant resolved once per request; token requests at about twice the rate)*
- [x] PostgreSQL: indexes from `pg_stat_statements` under load, pool and statement timeout
      settings *(pool, statement, lock and idle-in-transaction timeouts configurable since the
      database outages work, `storage.pool`; under load no index is missing; dependency
      statistics on client sessions keep their lookups on the primary key)*
- [x] Session storage: decide on load-test data (decision 2); optional Redis/Valkey backend for
      sessions, authentication sessions, single-use entries and login failures *(decided:
      PostgreSQL only, no Redis/Valkey backend; m21-ha.md "Session storage": the database spends a
      third to a sixth of an instance's CPU on a refresh or login, and an asynchronously
      replicated store would lose used codes, rotated refresh tokens and logouts on failover)*
- [x] Per-tenant rate limits (decision 19) and quotas (realms, clients, users) enforced in the
      admin API *(rate limits per instance; the tenant's own limits through the admin API apply
      at once on every instance, server defaults in `limits`; quotas checked by the admin API,
      imports, dynamic registration, self-registration and first broker login)*
- [x] Zero-downtime upgrades: expand/contract migration policy, migration lock, separate
      `kc-server migrate` *(older builds tolerate newer migrations; `storage.migrations =
      "verify"`; a test refuses breaking statements outside `*_contract.sql` migrations)*
- [x] Container image: minimal, non-root, read-only file system, multi-arch, SBOM *(distroless,
      user 65532, `linux/amd64` and `linux/arm64` cross-compiled, SBOM attestation listing the
      crates through `cargo auditable`; the Helm chart and hardened systemd units in `deploy/`,
      rolled forward and back under traffic on k3s without a failed request)*
- [x] Failure tests: instance kills during logins, database failover → retryable errors only
      *(database: dropped connections, a server turned read-only, a frozen server and an address
      still leading to a standby after a failover end as `Unavailable` (503, `Retry-After`) and
      recover without a restart, tested against PostgreSQL and a streaming standby; instances: every step of a login on another instance, repeated answers and code
      exchanges after an instance died; rolling updates and rollbacks on k3s under traffic)*
- [x] Client addresses behind reverse proxies: `Forwarded` / `X-Forwarded-For` honoured from
      configured trusted proxies only (sessions, login and admin events, brute-force protection)
- [x] `docs/migration/m21-ha.md` (Infinispan and multi-site vs this design) *("Several sites":
      Keycloak's multi-cluster v1 and v2 against one primary with a synchronous standby in
      another site; connections that lead to a standby are refused, so a stale address after a
      failover delays an instance instead of failing its writes)*
- [x] Health monitor: probes read a report published by a background monitor; only instance
      faults (storage, draining, extension checks, clock skew against the storage's clock) gate
      readiness; cache bypass, pool saturation, stopped jobs, event outbox lag and components
      (calls waiting for a slot, failing operator components) are reported as degraded;
      liveness fails only when the monitor stalls; the public port gets no reasons

### M22 - Hardening & release 1.0

Goal: a security-reviewed, fuzzed and documented release with supported deployment artifacts.
Needs: everything planned for 1.0.

- [x] Threat model per surface (login pages, token endpoint, admin API, brokering, SAML, LDAP);
      checklist against OWASP ASVS L2 and RFC 9700 *(`docs/threat-model.md` has an entry for
      every surface: WebAssembly components, OAuth endpoints, login pages, admin API, LDAP,
      brokering, SAML; `docs/security-checklist.md` stands against RFC 9700 and ASVS 5.0 levels
      1 and 2, with what is not met yet under its open items)*
- [ ] External security review and fixes
- [x] Property tests (`proptest`) for validated names, claim paths, encodings, JOSE, OTP,
      request parameters, client credentials, claims, brute force and password policies
- [ ] Continuous fuzzing of all parsers in CI (ClusterFuzzLite) with maintained corpora
      *(`fuzz/` crate with JWS, form, claim path and token targets and seeds;
      `docs/testing.md`)*
- [ ] Supply chain: `cargo deny`, `cargo audit`, signed images, CycloneDX SBOM *(`deny.toml`
      checked before every merge: RustSec advisories, licenses, bans and sources; remediation
      timeframes and the SBOMs in `docs/supply-chain.md`; signed images and a scheduled check
      wait for CI)*
- [x] Key and secret encryption at rest (closes part of the M3 open item): envelope encryption
      behind a `KeyEncryptionKey` port (file, cloud KMS); also SMTP, LDAP and IdP secrets
      *(PostgreSQL seals every `Secret` with per-tenant AES-256-GCM-SIV data keys wrapped by key
      files or by a key of an OpenBao or Vault Transit engine, `storage.encryption`;
      `kc-server rekey` rewraps data keys, rotates them and seals what was stored in the open;
      keys of AWS KMS with access keys or a web identity (EKS), of Google Cloud KMS with a
      service account key or the metadata server (GKE), of Azure Key Vault with a workload or
      managed identity or a client secret (AKS); all in the Helm chart)*
- [x] Secret references in configuration (`file:`, `env:`) for bootstrap and database secrets
      (and the webhook secret)
- [x] Helm chart: deployment, main and management services, HPA, PDB, ServiceMonitor, migration
      job; tested on kind in CI *(done in M21 with Ingress, `HTTPRoute`, `NetworkPolicy` and a
      values schema; tested on k3s by hand, CI waits for the CI decision)*
- [ ] Docs site (Starlight over `docs/`, rustdoc below `/api/`): getting started, generated
      configuration reference, rendered OpenAPI, concepts, operations, Keycloak concept map from
      `docs/migration` *(started in `site/`: overview, concepts, how a login works and where
      data lives with diagrams traced to the code, the existing pages, the API reference, the
      configuration guide, feature flags and the configuration reference generated from
      `kc-server config-schema`, extension guides with Rust, JavaScript and Scala examples;
      published to GitHub Pages from the `gh-pages` branch by `site/scripts/publish.sh`, without
      the internal pages; deployment guides and OpenAPI follow)*
- [x] Stability policy: semver for `/v1` APIs, configuration and the export format
      *(`docs/stability.md`: every surface with what breaks it, rolling and skipping upgrades,
      the WIT package and the compatibility profile)*
- [x] Release automation: changelog, tagged binaries and images, the admin API's OpenAPI
      document as a release asset *(`scripts/release.sh`, run by hand until CI: the gate, static
      binaries and the image from one build of the commit, the chart, the OpenAPI documents and
      JSON Schemas, checksums, the tag and the GitHub release; `docs/releasing.md`)*
- [ ] OpenID certification of the passing profiles
- [x] Server guarantees: no 3xx on token, userinfo, JWKS, admin and extension endpoints; NUL and
      other hostile input rejected in validated newtypes; JWKS keeps passive keys during rotation;
      secure defaults (full scope off, exchange and impersonation off per client, verified e-mail
      before linking, delegated admins within their scope) *(each checked by tests: machine
      endpoints at redirecting aliases, `Cc`/`Cf` input against every name type, JWKS after a
      rotation, locked-down `Client::new` and providers; delegation by the escalation, subtree
      and authorization matrix tests)*

### M23 - Keycloak compatibility profile (optional)

Goal: existing Keycloak-based applications run against Kikkuroku without code changes, through
an opt-in profile at the edges; the core and the own APIs stay as they are.
Needs: M8 (admin services), M9 (import), M18 (impersonation).

- [x] Compatibility token profile per client (`access_token_profile`): `azp` and a
      `typ: "Bearer"` claim in access tokens, as Keycloak's adapters expect
- [x] Keycloak's post-logout `+`: `post_logout_redirects: AlsoRedirectUris` also allows the
      client's redirect URIs after logout
- [x] Crate `kc-admin-compat` behind a Cargo feature (off by default): Keycloak's admin REST paths
      and representations for users, groups, clients, client roles by name, role mappings,
      composites, credentials, admin events and the user profile; Keycloak semantics (`Location`
      on create, bare arrays, `first`/`max` without cap, partial `PUT`, `DELETE` with a body,
      OAuth-style errors), translated in process onto the native API (feature `keycloak-compat`)
- [x] The password-policy check a widely used Keycloak extension serves
      (`POST /realms/{realm}/password-policy/validate`), over native checks for an account
      (`/users/{id}/password/validate`) or a login (`/settings/password-policy/validate`) that
      name the rules they leave undecided
- [x] Impersonation as a widely used Keycloak extension does it: the client attribute
      `impersonation.token-exchange.enabled`, session notes `IMPERSONATOR_ID`/
      `IMPERSONATOR_USERNAME` on the impersonation session and a derived `impersonation.target`
      on the actor's, and `POST …/protocol/openid-connect/impersonate` behind
      `impersonation.endpoint`; the actor must supervise the target's roles
- [ ] Differential tests: the same requests against Keycloak 26 (testcontainers) and Kikkuroku,
      responses compared
- [x] Import of a Keycloak realm JSON subset (clients with given secrets, scopes and mappers, roles
      with attributes and composites, groups, service-account role mappings, user profile) -
      `POST /admin/realms` translates scopes, roles, composites, clients (with secrets), groups,
      users (with exported hashes or plain passwords) and service-account mappings into a realm
      document imported in one transaction, with the OpenID Connect protocol mappers of clients and
      client scopes, the scope mappings, the user profile component, and the realm's token,
      session, login, brute-force, OTP, password policy, event, locale, security header,
      CIBA/PAR/device, ACR and WebAuthn settings (SMTP, default scopes and groups, identity
      providers and flows stay out, see m23)
- [x] Migration guide for applications: password grant → headless login or client credentials,
      wildcard redirect URIs → a fixed callback, polling admin events → event sinks -
      [`docs/migrating-applications.md`](docs/migrating-applications.md)

### M24 - Extensions as WebAssembly components

Goal: the operator and tenants extend the server with WebAssembly components at runtime, without
a restart, isolated from the server and from each other; compiled-in Rust extensions stay.
Needs: M4 (extension wiring), M21 (invalidation bus, tenant limits). Design:
[`m24-wasm-extensions.md`](docs/migration/m24-wasm-extensions.md).

- [x] Design: worlds per extension point, configuration on two levels (installation settings
      through `[extensions.<name>]` / `KC_EXTENSIONS__…` for the operator, sealed in storage for
      tenants; settings per use checked against the component's schema), limits, storage, HA
- [x] `CustomMapper` becomes `async` and may fail: a failing mapper fails the token request
      with `server_error`; built-in mappers unchanged
- [x] `kc-wasm`: wasmtime engine (pooling allocator, epoch interruption, memory limits, slots),
      the WIT package `kikkuroku:extension` in `wit/`, WASI without files, environment or
      network; `rust-version` 1.97 for `kc-wasm` only, server feature `wasm` off by default
- [x] Protocol mappers as components, the operator's from `components.directory` with their
      `[extensions.<name>]` settings (secret ones through `env:` and `file:`); overhead per call
      measured *(40 µs per call, p99 52 µs; m24-wasm-extensions.md)*
- [x] IdP mappers as components: the account's profile and attributes; roles and groups stay
      with built-in mappers. One component may implement several extension points
- [x] Profile validators as components: awaited validators give verdicts before the profile's
      synchronous rules run, on every path that validates a profile; values without one are
      refused
- [x] Event sinks as components; outbound HTTP through the host's `http` interface: declared
      hosts, `https` only, public addresses only (the resolver hands out checked addresses),
      requests, size and time limited per call
- [x] Storage of tenants' components, installed per realm: `ExtensionRepository` with modules
      stored once per realm by SHA-256 and installations with sealed secret settings, row-level
      security, the realm's cache and invalidations, both backends and the conformance suite
- [x] Admin API of tenants' components (`components.realms`, off by default): modules uploaded
      and described, installations created, updated, enabled and removed with write-only secret
      settings, names of the server's providers refused, admin events
- [x] Protocol mappers of tenants' components: realms' mappers resolve their installations with
      the request's transaction; modules compile once per instance and hash, checked against
      it, in a bounded cache shared by every tenant
- [x] Identity provider mappers, profile validators and event sinks of tenants' components:
      found with the request's transaction (sinks queued without compiling and resolved by the
      event outbox in a transaction of their own)
- [x] Calls of components counted by extension point, origin and outcome
      (`kc_component_calls_total`, `kc_component_call_duration_seconds`; realms' components
      named only with `telemetry.realm_labels`)
- [x] Tenants' components: settings per use checked when written (protocol mappers, identity
      provider mappers and profile validations naming an installation, through the admin API)
      and imported (the mappers of realm and tenant documents, dry runs included)
- [x] Tenants' components: quotas per tenant (installations, stored module bytes)
- [x] Tenants' components: limits per tenant - `limits.extension_concurrency`,
      `extension_cpu_millis`, `extension_memory_mib` (server defaults and each tenant's own): a
      tenant's calls hold its own slots besides the runtime's and run with its CPU and memory
- [x] Realm routes as components (world `route-component`, the server's own request and
      response records): the operator's and realms' components answer at
      `…/realms/{realm}/ext/{name}`, with the token's subject; credentials withheld, cookies and
      the server's security headers dropped, answers sandboxed by CSP
- [x] Authenticators as components, the operator's (world `authenticator-component`): pages
      described as data and shown by the theme's `component` template, state kept per step,
      wrong answers counted by brute-force detection, example `push_approval`
- [x] Realms' authenticators (found among the realm's installations when a flow runs; flows
      naming them checked against the installation)
- [x] Required actions as components (world `required-action-component`): the operator's and
      realms' installations, registered in realms through the admin API, example
      `consent_record`
- [x] Guest crate for Rust, examples in Rust and JavaScript, author documentation
- [x] Components compiled to Wasm GC: GC, function references and exceptions on, the copying
      collector, one heap per slot bounded by `memory_mib`; a Scala 2.13 example (scala-wasm, an
      IBAN validator) and a fixture showing the bound *(Scala 3 does not build components yet:
      scala-wasm reads WIT exports in its Scala 2 compiler plugin only)*
- [x] Tenants' components in tenant documents (export/import)
- [x] Fuzzing of the host boundary; threat model entry (M22) *(`component_schema`,
      `component_calls` and `component_load` targets; `docs/threat-model.md`)*
- [x] Hosts set by the installation: a declared `{url}` is the host of the URL in that
      installation setting, so published components are configured, not rebuilt
- [x] Kafka as an example component: events through the Kafka REST API v2 (Strimzi Kafka
      Bridge, Confluent REST Proxy, Redpanda) instead of a producer in the server (M10)
      *(`sdk/rust/examples/kafka_events.rs`)*
- [x] Components installed by reference, as Grafana installs plugins: OCI artifacts pinned by
      digest, pulled at startup, listed in the Helm chart *(`[components.install]`,
      `[components.registries]`)*

## Not ported

Besides the list in [`m1-domain-model.md`](docs/migration/m1-domain-model.md#not-carried-over):

| Keycloak feature | Reason |
|------------------|--------|
| Implicit and hybrid flows, `response_type` other than `code` | removed by OAuth 2.1 / RFC 9700 |
| Password grant, direct grant flow | removed by OAuth 2.1; apps never see passwords |
| Login, account, admin and welcome themes (FreeMarker, consoles) | no GUI; minimal server-rendered login pages only |
| Scripts provider (JavaScript authenticators, mappers, policies) | arbitrary code in the IdP and a JS engine; WebAssembly components instead (M24, decision 16) |
| Kerberos/SPNEGO (also via LDAP), SSSD federation | blocking native GSSAPI/D-Bus bindings, intranet-only |
| Docker registry v2 protocol | niche |
| Token exchange v1 (`subject_issuer`, internal-to-external) | legacy preview; RFC 8693 exchange and assertion grants instead (M18) |
| Fine-grained admin permissions v1 | superseded by v2-style permissions (M8) |
| Adapter features: installation files, admin URL callbacks, `k_*` endpoints | Keycloak adapters are end-of-life |
| OIDC Session Management iframes (check-session, login status, third-party cookie check) | broken by third-party cookie blocking; back-channel logout and `prompt=none` instead |
| Client-initiated account linking (`/broker/{alias}/link`) | replaced by the `idp-link` application-initiated action (M14) |
| Cookie-based admin impersonation | needs the admin console on the server's origin; impersonation links and token exchange with `act` instead (M18) |
| UMA 2.0 (permission tickets, user-managed sharing, claims gathering), JavaScript policies, policy enforcer adapters | rarely deployed, large surface; reduced Authorization Services (M20) |
| SAML artifact binding, ECP/SOAP, SAML 1.1, SHA-1 signatures, RSA 1.5 and 3DES encryption | legacy profiles and algorithms |
| Social providers without OIDC or plain OAuth 2.0 (Twitter OAuth 1.0a, Instagram, StackOverflow, OpenShift v3) | generic connectors with presets as data (M14) |
| Keycloak-to-Keycloak broker (`keycloak-oidc`, external role mapper) | generic OIDC covers it |
| Google reCAPTCHA authenticators | vendor-specific; bot-protection port (M11) |
| Vault SPI (`${vault.*}`) | secret references and encryption at rest (M22) |
| Infinispan, cross-site replication | sessions live in storage; invalidation bus (M21) |

Deferred beyond 1.0 (revisit then): OpenID for Verifiable Credentials (OID4VCI issuer, OID4VP
broker) and Workflows (both preview in Keycloak 26.x, specs moving); client types, dynamic
scopes and Rich Authorization Requests (experimental in Keycloak); workload-identity client
authentication (Kubernetes service account tokens, SPIFFE); Client ID Metadata Documents;
transient brokered users; LDAP no-import mode; admin and account GUIs.

## Open decisions

1. Administration: system tenant with an operator realm + admin realm per tenant (proposal: yes).
2. Hot session state: PostgreSQL only vs. Redis. Decided: PostgreSQL only, on the M21 load tests
   (m21-ha.md "Session storage"): the database is not what runs out, sessions commit durably
   and together with events and e-mails, and failovers lose no session write. A Redis backend
   for the session repositories can still be added behind the same traits.
3. Project license (port of Apache-2.0 code: keep attribution).
4. Template engine for pages and e-mails (M7): `minijinja` (runtime, sandboxed, autoescape,
   overridable per tenant later) vs `askama` (compile-time checked, no runtime overrides).
   Proposal: `minijinja` with typed view models and embedded built-in templates.
5. Message catalogs (M7): Fluent (`fluent-bundle`, plurals) vs flat key/value files. Proposal:
   Fluent; realm `LocalizedTexts` override single messages.
6. Branding (M7): typed branding settings per realm (name, logo, colours) vs uploadable
   templates and CSS. Decided: realms get typed settings only (layout, seed colour, logo, panel
   image); the operator replaces components, layouts and CSS from a theme directory, reloaded
   live. Tenants' own templates would run with the page's nonce on a shared origin, so there
   are none.
7. SSO cookie (M7): opaque secret hashed on the user session (revocable, no key involved) vs a
   signed identity token as in Keycloak. Decided: opaque.
8. Admin authorization (M8): typed admin roles on a built-in `realm-management` client plus
   FGAP v2-style permissions evaluated by `kc-authz`, shared with M20. Proposal: yes.
9. Admin API conventions (M8): URL versioning (`/v1`); PUT vs JSON Merge Patch; `ETag`/
   `If-Match` (needs versions on configuration aggregates); cursors vs offsets. Proposal: `/v1`,
   PUT plus Merge Patch for setting groups, ETags, opaque cursors (keyset storage) for users,
   events and sessions, offsets elsewhere.
10. OpenAPI tooling (M8): `utoipa` vs `aide`. Decided: neither - `schemars` schemas (JSON
    Schema 2020-12 is OpenAPI 3.1's dialect) and a document built from the route table the
    router is built from, so the two cannot drift. The spec is not committed: the server serves
    it, `cargo run -p kc-admin-api --example openapi` prints it, and releases attach it. Unions
    stay `oneOf`, tagged ones with a `discriminator` and named variants, rather than being
    flattened into objects of optional members, so generated clients keep their types.
11. E-mail delivery (M11): send inside the request vs a transactional outbox drained by a job.
    Decided: outbox - no mail for rolled-back work, retries, survives restarts; e-mails are
    queued rendered in the request's transaction and sent at least once by a job.
12. WebAuthn (M13): `webauthn-rs-core` vs own ceremony code on `kc-crypto`. Decided: own
    ceremony code in `kc_crypto::webauthn` on aws-lc-rs and rustls-webpki behind the
    `CeremonyVerifier` port (`webauthn-rs-core` links OpenSSL), own types in the model.
13. XML security (M19): bind libxmlsec/libxml2 (C, blocking FFI, signature-wrapping history) vs
    an own strict subset on `quick-xml` + `aws-lc-rs`. Proposal: own subset in `kc-xmlsec`,
    fuzzed.
14. LDAP (M16): import mode only vs also no-import (live proxy). Proposal: import only for 1.0;
    the storage contract and queries stay local.
15. Cross-instance invalidation (M21): PostgreSQL `LISTEN/NOTIFY` vs Redis pub/sub vs NATS.
    Decided for now: `InvalidationBus` trait with `LISTEN/NOTIFY` sent after commit (no extra
    infrastructure); other transports can implement the same trait.
16. Extensions beyond compiled-in Rust: none vs WASM components (the scripts provider's
    successor). Decided: WebAssembly components besides compiled-in Rust, installed by the
    operator and by tenants (M24, `m24-wasm-extensions.md`).
17. Metrics (M10): `metrics` + Prometheus exporter vs OpenTelemetry metrics only; tenant label
    cardinality. Decided: Prometheus on the management port, OTLP for traces; no tenant, realm,
    client or user labels for now, tenant/realm labels become an opt-in.
18. Keycloak realm converter: an offline, one-way tool from Keycloak exports to our format (not
    runtime compatibility). Proposal: after 1.0, only on demand.
19. Rate limiting (M21): per-instance buckets vs shared state. Proposal: per instance; brute
    force (shared, in storage) remains the correctness mechanism.
20. Organization hierarchy (M15): organizations with parent organizations (e.g. a reseller and
    its customers) vs flat organizations as in Keycloak. Decided: flat; structure within a
    customer comes from its organization groups.
