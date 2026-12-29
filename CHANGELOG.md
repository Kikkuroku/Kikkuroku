# Changelog

What changed in each release of Kikkuroku, newest first. Before 1.0, a minor release may break
a surface; each such change is listed under **Breaking** with what to do about it. What counts
as a surface and what breaks one: [docs/stability.md](docs/stability.md).

## 0.1.1 - 2026-12-29

### Breaking

- The headless `continue` endpoint requires the `step` and `step_token` of the current challenge
  and answers a request naming an `Origin` only for the client's web origins (#773). An
  application with its own login form sends back both values from the challenge it answers, and
  is registered with its web origins. This closes a vulnerability, so it comes in a patch release.

### Added

- **Browser admin UIs:** the built-in public client `admin-ui` in every admin realm signs
  people in with the authorization code grant and PKCE, also through headless login. Its
  redirect URIs come from the new setting `admin.ui`, and every start applies them to the
  admin realms, including those from 0.1.0
  ([m8](docs/migration/m8-admin-api.md#authorization)).
- **`GET /admin/v1/realms/{realm}/me`:** who calls and what they hold in the realm: the user,
  the issuer and reach, the `realm-management` roles, the organizations they administer, and
  the step-up with the session's authentication time
  ([m8](docs/migration/m8-admin-api.md#the-caller-get-me)).
- **Permission checks:** `POST …/permission-checks` answers whether the caller may perform
  operations of the API, and the refusal they would get, without performing them
  ([m8](docs/migration/m8-admin-api.md#fine-grained-permissions-evaluation)).
- **Explained admin permissions:** `POST …/permissions/evaluations` shows what the realm's
  fine-grained admin permissions decide for one administrator and one entity, and which
  permissions and policies decided it.
- **Tenant usage:** `GET /t/{tenant}/admin/v1/usage` answers what a tenant holds against each
  quota, for its administrators and for operators
  ([m8](docs/migration/m8-admin-api.md#tenants-operators)).
- **Where effective roles come from:** `GET …/users/{id}/role-mappings/effective/origins` lists
  each effective role with the ways the user holds it: directly, through a group, or through
  the default role, and the composites in between
  ([m8](docs/migration/m8-admin-api.md#user-queries)).
- **Delegated administrators list their groups:** `query-groups` lets `GET …/groups` show the
  topmost groups fine-grained permissions let the caller view, with their paths, as
  `query-users` does for users; before, it granted nothing
  ([m8](docs/migration/m8-admin-api.md#authorization)).
- **Entity history:** admin events filter by `resourcePath`, the events of one entity and of
  what lies below it, e.g. `resourcePath=clients/{id}`
  ([m8](docs/migration/m8-admin-api.md#admin-events)).
- **CORS on the admin API** for the origins of `admin.ui.redirect_uris` only, without
  credentials. The headless login endpoints answer preflights and let their client's web
  origins read the answers.
- **Paths the admin API does not route answer a problem:** 404 with the code
  `error-unknown-operation`, and 405 with `Allow` for a method a path does not serve. The admin
  UI's origins get CORS headers on every answer below `/admin/v1`, refusals included, so a
  browser can tell a server lacking an operation from one that is away
  ([m8](docs/migration/m8-admin-api.md#errors)).
- **Impersonation links:** `POST …/users/{id}/impersonation` answers a single-use link that opens
  a client signed in as the user, for administrators of the realm, the tenant and the
  installation. Sessions name who acts in them (`impersonatedBy`), and tokens carry `act` with
  `iss` ([m18](docs/migration/m18-grants.md#impersonation-links)).
- **Token preview:** `GET …/clients/{id}/token-preview?user=…&scope=…` shows the access token, ID
  token, userinfo and introspection claims a client would get for a user, and which mapper wrote
  each, without issuing anything ([m8](docs/migration/m8-admin-api.md#token-preview)).
- **Cluster status for operators:** every instance stores its health report after each round,
  and `GET /t/system/admin/v1/cluster` lists the instances that reported recently with their
  version, checks and the jobs they hold
  ([m21](docs/migration/m21-ha.md#health-and-probes)).

### Changed

- **Headless login asks for a missing profile:** a user whose profile misses what the realm's
  user profile asks for gets an `update_profile` challenge instead of `browser_required`, so a
  first administrator created without an e-mail address or names signs in from an admin UI's
  own form ([m7](docs/migration/m7-browser-login.md#headless-login-not-in-keycloak)).
- **HSTS is the server's on every answer:** login pages no longer send their realm's
  `Strict-Transport-Security`; the server's `http.strict_transport_security` applies, over
  https only. A realm's `strictTransportSecurity` is kept but not sent.
- **`chrono` is gone** (RUSTSEC-2026-0543, unmaintained): instants use the `time` crate and
  range from the year -9999 to 9999. Later ones, which only absurd lifespans reach, read as the
  last instant, stored ones too.

### Fixed

- During a storage outage requests fail after `acquire_timeout_secs` once, not two or three
  times over: the tenant's rate limit, the realm's TLS requirement and alias redirects answer
  `503` at the first unavailable storage instead of passing the request on.
- The admin API answers `503` with `Retry-After: 5` during storage outages, and `Retry-After:
  1` after a concurrent modification.
- The admin and account APIs report a storage outage met while verifying the bearer token as
  "the storage is unavailable", not as a concurrent modification; this showed while the cache
  still served the tenant and the realm, as on the instances of a cluster in the seconds after
  the database froze. The account API sends `Retry-After` as the admin API does.
- Logouts and other login steps that meet a storage outage inside the protocol answer `503`
  with `Retry-After` instead of `500`.
- A change sent with `If-Match` that loses to a concurrent change answers `412`, not `409`
  telling to retry.
- The cache stops trusting a silent invalidation listener after 6 s instead of 35 s; the
  listener's connection is named `kikkuroku-invalidations` in `pg_stat_activity`.
- A storage key id that looks like a number is refused with how to give it, instead of a
  generic error.

### Security

- lettre 0.11.24 (RUSTSEC-2026-0560 to 0565): SMTP replies forged through STARTTLS, command
  injection through bare line endings, messages to a quoted local part sent elsewhere, and
  panics or unbounded memory on what a mail server or a display name holds.
- Wasmtime 50.0.3 (RUSTSEC-2026-0566 to 0573): extensions could grow host memory without
  bound through empty writes, or abort or crash the server through stale GC pointers and
  cancelled streams.
- **Imported password hashes are bounded:** an Argon2 hash asking for more than 64 MiB of
  memory, 16 passes or 16 lanes is refused when imported, and one already stored never
  matches. Before, a realm's administrator could store a hash that made every login attempt
  for its user exhaust the server's memory or hold a hashing slot without end
  ([m8](docs/migration/m8-admin-api.md)).
- **XML documents are bounded in namespaces:** at most 32 namespace prefixes are in scope at
  an element. Before, a SAML message of a few kilobytes, which anyone may send, could make
  the parser hold gigabytes: every element declaring a namespace kept a copy of its whole
  scope ([m19](docs/migration/m19-saml.md)).
- **Silent and back-channel logins skip nothing:** `prompt=none` runs the client's flow,
  the user's due required actions and the scope questions, and answers
  `interaction_required` or `access_denied` where it used to answer a code; CIBA and JWT
  bearer grants refuse users whose account is not set up. A restarted login keeps no
  secrets or session notes of the attempt before it, an action link's session cannot be
  restarted or switched to another user, and conditions on organizations use the
  organizations of the user once known.
- **SAML brokering and clients are stricter:** an encrypted assertion offers at most four
  keys and, where the response must be signed, nothing is decrypted before its signature
  holds; a provider's logout request is taken once and for five minutes; a client's binding
  and consumer URL are one registered pair; a provider's sign-on and logout URLs may not
  use a script scheme; and the return from a brokered login keeps the identity cookie
  ([m19](docs/migration/m19-saml.md)).
- **Delegated admins stay below the admins above them:** `manage-users` no longer manages
  organization administrators or the subjects of fine-grained permissions the caller lacks,
  nor ends their sessions; composites of the default role and of `realm-management` roles,
  changes to the realm's keys, and both export routes take `realm-admin`. Before, an admin
  with one of the manage roles could reach the powers of a realm admin through these routes
  ([m8](docs/migration/m8-admin-api.md#authorization)).
- **Group and component trees stay trees:** moves of a realm's groups, and of its
  components, take turns, so two moves that overlap can no longer store a parent cycle, and
  every walk up a tree ends on one that is already stored. Before, an admin moving groups
  from two requests at once could store a cycle that made every token grant, admin request
  and account request of the group's members overflow the stack.
- **LDAP providers are guarded like identity providers:** pointing a provider at other
  servers, certificates, vendor or user entries, removing or unlinking its imported users,
  and deleting it while it has imported users take a realm admin. Deleting a mapper of, and
  syncing, a provider that may grant admin roles do too. Before, an admin with
  `manage-realm` could move a provider to a directory of their own and sign in as any
  imported user. Syncs, removals and unlinks are admin events, and the user routes no longer
  answer the directory's own error texts
  ([m16](docs/migration/m16-user-profile-ldap.md)).
- **Password policies and realm imports are bounded:** a password pattern has at most 512
  characters and a compiled size of 256 KiB, a new password at most 1024 characters, the
  history at most 24 entries, and a realm import at most 10 000 entities besides users.
  Before, a realm's administrator could set a pattern or send an import that kept the
  server busy for every password check or for minutes
  ([m9](docs/migration/m9-export-import.md)).
- **The bootstrap administrator is made once:** the bootstrap administrator and admin
  client are created only while `master` has no holder of `realm-admin`, the administrator
  chooses a new password at the first sign-in, and a start with bootstrap settings left in
  place warns. Before, every start created the account again with the configured password
  when it was missing, so whoever knew that password could get a realm admin back after the
  account was removed ([m8](docs/migration/m8-admin-api.md)).
- **Extensions cannot steer the proxy in front:** answers of component routes drop the
  `x-` headers that reverse proxies act on (`x-accel-`, `x-sendfile`, `x-lighttpd-`,
  `x-litespeed-`, `x-reproxy-`, `x-forwarded-`). Before, an extension could make the proxy
  serve an internal location or file under the server's origin
  ([m24](docs/migration/m24-wasm-extensions.md)).
- **One tenant's slow deliveries no longer hold up the others:** the e-mail outbox and the
  event outbox serve eight tenants at a time and end a tenant's share of a round after one
  interval. Before, a tenant whose mail server or event sink stalled delayed every other
  tenant's e-mails and events ([m11](docs/migration/m11-email.md)).
- **Authorization policies are bounded and judge their own claims:** an aggregate policy
  nests at most 8 levels and decides at most 1024 policies, and a claim policy reads a
  token's claims only when the token was issued to the resource server itself. Before, a
  nested aggregate could overflow the stack of every permission request, and a client
  could satisfy another resource server's claim policy with claims from its own mappers
  ([m20](docs/migration/m20-authorization.md)).
- **An invitation registers the invited address only:** registration started from an
  invitation refuses any other e-mail address and creates no account. Before, whoever held
  an invitation link could register with an address of their choice and join the
  organization with it ([m15](docs/migration/m15-organizations.md)).
- **Narrowed tokens stay narrow at userinfo and introspection:** both answer only the
  claims of the scopes the token's own `scope` claim names. Before, a token narrowed to
  `openid` still got the e-mail, name and other claims of every scope of its session
  ([m6](docs/migration/m6-oidc.md)).
- **A tenant's domain serves that tenant only:** the `/t/{tenant}` routes answer 404 on a
  host that is another tenant's domain. Before, one tenant's pages and endpoints could be
  reached under the origin of another tenant's domain
  ([m4](docs/migration/m4-server.md)).
- **Organization links and permission evaluation ask for more:** a provider link makes
  managed members only of accounts the first broker login created, and setting such a link
  also takes `manage-users`; evaluating permissions for a named user takes the right to
  view that user. Before, an organization's admin could turn existing accounts into managed
  members, and evaluation told whether a user exists
  ([m15](docs/migration/m15-organizations.md)).
- The configuration cache keeps one value per lookup and is bounded by bytes (`cache.max_bytes`, 256 MiB by default): repeated writes by a realm administrator no longer grow every instance's memory (#745).
- User federation syncs: a tenant runs one sync at a time on an instance, a sync is claimed only when it can run, and none runs longer than `jobs.federation_sync_max_run_secs` (30 minutes): stalling directories of one realm no longer stop the syncs of other tenants (#743).
- CIBA: a client has one authentication request pending per user; another is refused with `access_denied` until the user decided (#763).
- The update e-mail action sends a user one confirmation link per 30 seconds, whatever the address and the login (#781).
- Organization invitations are resent at most once per 30 seconds, and the `email` event listener tells a user of failed logins once per 15 minutes (#777).
- A purge round goes on past a tenant whose purge fails, and periodic jobs renew their lease while a round runs (#799).
- Realms' WebAssembly components: an upload asks the tenant's quota before its module compiles; one tenant compiles in at most half of the compile slots, and uploads no longer evict the compiled modules installations run (#750).
- Calls of realms' components wait for a free slot at most `components.realms.queue_millis` (new, 250 ms) instead of the whole wall time, so queued logins and token requests no longer hold database connections for seconds (#751).
- At most `components.realms.waiting` (new, 16) calls of realms' components wait for a slot on an instance, and more fail at once, so together with those running they hold at most 24 of the pool's 40 connections; startup warns when the pool is not larger. Realms' protocol mappers, identity provider mappers and profile validators end after `components.realms.mapping_wall_millis` (new, 500 ms) instead of 5 s (#751).
- The memory limit of a component call bounds all its linear memories and its garbage-collected heap together, and a call holds at most 1,024 host resources (#804).
- The bootstrap administrator and admin client are no longer created once anyone effectively holds `realm-admin`, including through groups and composite roles.
- `kc-server export --file` writes a new file readable by its owner only and no longer follows links or replaces files without `--force` (#809).
- Secret settings in `KC_` variables are taken as written (all-digit, boolean-looking and quoted secrets work) and are never shown in configuration errors (#810).
- The management listener binds loopback by default and warns when reachable from other hosts without a metrics token; the Helm chart refuses a metrics token it would not store (#811).
- The plain log format quotes values so remote text cannot forge fields (#808).
- With `keycloak-compat`: Keycloak-style admin routes obey the realm's TLS requirement and record the caller's address, and their path parameters can no longer steer the in-process request to another native route (#794, #795).
- Tokens made from another token (token exchange, `uma-ticket`) keep to the organizations of the login behind it, to the scopes its grant held, and keep naming a delegate in `act`; public clients no longer turn another client's token into their own (#716, #762, #765).
- Resource server policies judge the client that receives the answer of the `uma-ticket` grant (#772).
- Authorization codes and refresh tokens yield tokens for the scopes and `acr` of their own authorization; a replayed code ends its refresh tokens under every refresh token policy; introspection reports a refresh token active only while it can still be used (#761, #760, #766).
- Scopes never shown in `scope` stay with every token of their session, fixing lost `sub`/roles after a wider re-authorization (follow-up to #717).
- Request objects without `nbf` live at most an hour; the `request-objects` client policy now refuses plain authorization and pushed requests (#758, #759).
- Password hashing lets a bounded number of callers wait (twice the permits, five seconds each) and answers the rest with 503 and `Retry-After`, so queued logins can no longer hold every database connection (#730).
- Imports hash passwords on at most half of the hashing permits and cannot starve logins (#741).
- The user count for admins without `view-users` reads at most 10 000 candidates and is refused as too broad beyond that; it no longer nests one future per batch (#739).
- `GET document?users=true` is refused for realms with more than 500 users; such realms export users page by page (#793).
- Password policy patterns compile up to 10 MiB instead of 256 KiB, so ordinary Unicode patterns such as `\w{8,64}` are accepted again; the 512 character limit stays (#729).
- Authorization request parameters and the bodies of the OIDC form endpoints are bounded; `code_challenge` and `dpop_jkt` must be SHA-256 digests (#715).
- Anonymous admin requests count against their address whatever their answer, so they cannot use up a tenant's admin rate (#748).
- A forwarded `https` scheme counts only when the proxy's own `Forwarded` hop names it; the TLS requirement fails closed on storage errors (#802).
- W3C trace context is continued only from trusted proxies (#803).
- Tenants with their own domain no longer share `__Host-` cookies when reached by path on the server's host.
- Client JWK Sets: one `jwks_uri` is fetched by one request at a time and failed fetches are remembered for `min_refresh_interval_secs`, so anonymous token and authorization requests can no longer make the server send one outbound request each or hold database connections for the fetch timeout (#714, #764).
- Dynamic client registration: the trusted-hosts policy also checks a client's `jwks_uri` and CIBA notification endpoint (#768); the `secure_client_uris` executor also checks the URL of a client's encryption keys (#771).
- Request objects: nothing is decrypted for clients without request object keys, and a JWE without `kid` is tried against at most two realm keys (#800).
- A username can no longer be another user's e-mail address, nor an e-mail address another
  user's username, in realms with unique e-mails (#724).
- Only realm admins change or delete a client the `admin-api` scope is bound to, its secret,
  mappers and scope mappings (#735).
- A forced profile sync whose new e-mail address belongs to another account keeps the old
  address instead of failing the brokered login (#783).
- Rehash on login no longer replaces password hashes stronger than the current parameters
  (#782).
- The login restart cookie carries only what the browser sent; logins from pushed
  authorization requests get none (#756).
- One client address gets a part of a tenant's realm request rate (`limits.realm_requests_per_address`, half by default), so one client cannot lock a tenant out (#747).
- Listeners close connections that stall in a request's head or body and cap open connections (`connections.*`) (#801).
- The client assertion and DPoP proof of a request that failed after authenticating can no longer be replayed: their `jti` is kept when the request's transaction is rolled back, and the request answers 503 when it cannot be kept (#757).
- Password policy and user profile patterns are compiled once per instance and kept in a bounded cache (1024 patterns, 128 MiB) instead of for every check (#729, #778).
- User profile patterns are limited to 512 characters and 10 MiB compiled; larger ones are refused when the profile is saved (#778).
- A page of `GET document/users` reads only the names user documents need, not the realm's whole configuration and module bytes (#793).
- Exports read the roles, groups, links, consents, organizations and credentials of a page of users with one query each, not with five or six queries per user (#793).
- Removing a credential through the account API needs the higher of the levels the realm's browser flow and the client's own flow check it at, so a client with a weaker flow no longer lowers the bar (#742, partial).
- Dependencies with security advisories are updated: `url` 2.5.9 (a nested `blob:` URL could overflow the stack in `Url::origin()` and end the process), `wasmtime` 50.0.5 (RUSTSEC-2026-0633, -0634, -0635, -0691, -0692, -0693), `cookie` 0.18.3 (RUSTSEC-2026-0594, not reachable here: the server never forks and uses no private cookies); the yanked `pin-project-lite` 0.2.17 is replaced.
- A login that completes as another user in the same browser ends the previous user's single sign-on session (#775).
- The headless login API answers only logins it started, for clients that still allow headless login; logins with pages cannot be finished without the page's form token (#773).
- SAML logout requests of clients that need not sign their requests ask the user before ending the browser's session, so a cross-site link no longer logs users out (#784).
- SAML messages are inflated and parsed on the blocking pool instead of the async workers.
- The single-use rule of #757 also holds for DPoP proofs sent with an access token to userinfo and the provider tokens endpoint: a proof stays used up when its request fails (#757).
- Login answers for one user are checked one at a time, so guesses sent in parallel no longer count as one failure; the answer that loses the turn gets 503 with `Retry-After` (#726).
- The headless continue endpoint no longer reveals whether a login exists to callers without its session token (#773).
- The server refuses to start as a superuser or `BYPASSRLS` database role, since row level security would not separate tenants; `storage.privileged_role = "warn"` overrides this for development (#797).
- LDAP membership mappers reading a user attribute (`memberOf`) require a groups base (`groupsDn`) and count only groups whose whole DN lies below it; a same-named group elsewhere in the directory no longer grants the mapped role or group. Existing mappers grant nothing until they are given a base (#752).
- The state of a logout at an identity provider works once and only in the browser that started the logout; a replayed or foreign state is answered with an error page, no redirect, and the identity cookie is kept (#770).
- The cursor of a user query filtered by permission no longer names a user the admin may not view; a listing that meets 10 000 hidden candidates in a row ends without a cursor (#790).
- One import through the admin API hashes plain passwords for at most 50 users; larger imports are refused before anything is hashed (#741).
- Request objects that name a `jti` are accepted once per client until they expire, on every instance (#758).
- An `id_token_hint` alone no longer ends a session: logout skips the confirmation page only when the browser holds the cookie of the session a non-expired hint names (#769).
- Keycloak-compatible listings answer at most 1000 rows (100 without `max`) and no longer hold a whole collection in memory; clients that sent `max=-1` or no `max` must page with `first` (#796).
- The organization identity-first step no longer reveals whether an account exists, its organization, or that it signs in only through an identity provider: routing depends only on the organization named in the request and the domain of the address typed. The step settings `route_local_users` and `home_provider_attribute` are removed (#779).
- A periodic job's round stops once its lease is lost, so a job no longer runs on two instances after a failed renewal (#799).
- One address gets at most 5 invitation e-mails and 5 account-event notices per hour from a realm, counted across instances; further invitations answer 429 with `Retry-After`, further notices are dropped (#777).
- One-time codes (OTP and recovery codes) are limited to 5 wrong guesses per user in 15 minutes on all instances, also when the realm's brute-force protection is off (#725).
- LDAP: users disabled, locked or removed in the directory lose their sessions and offline tokens at the next token refresh or single sign-on; the directory is re-checked at most every `statusRecheckSeconds` (default 300), and a directory unreachable for longer than `statusGraceSeconds` (default 900) refuses the grant (#753).
- LDAP: users of unsynced providers with a password stored in the realm are checked against the directory at every password login (#806).
- Protocol mappers: a hardcoded role or an audience naming another client is stored only by an administrator who may grant that role or manage that client (#767).
- A role a `hardcoded_role` mapper adds reaches tokens only within the client's role scope. A client without full scope that relies on such a mapper needs the role mapped to it or to one of its client scopes (`PUT .../scope-mappings/{role}`) (#767).
- Account API: a client carries `account` roles only through its role scope, which realm admins alone extend with them; full scope no longer reaches the account API, so full-scope applications calling it need the roles mapped (#742).
- Invitations and e-mailed links match only accounts that verified the address; execute-actions links are bound to the address they were sent to and stop working when it changes, as do such links issued before this release (#776).
- An account holding an unverified address is no longer linked or joined by someone proving ownership of that address; where the user profile lets the address be empty, the unverified claim is taken off that account (#731).
- Sealed secrets are bound to their table and column (new sealed format `v2`; `v1` values still open and are rewritten on the next write or by `kc-server rekey`), and with encryption on an unsealed stored secret is refused unless `storage.encryption.accept_unsealed` is set. Builds older than this one cannot open `v2` values (#798).
- The WebAuthn AAGUID allow-list is enforced only on attested AAGUIDs: a policy with an allow-list needs attestation roots (`attestationRoots`), and registrations with no attestation, self attestation or a chain that does not reach a root are refused. Realms using `acceptable_aaguids` register no new credentials until roots are added (#728).
- Fine-grained admin permissions and their policies can be created, changed and deleted by realm admins only; `manage-realm` alone no longer suffices (#733).
- Component steps that check a short code count toward the limit of 5 wrong codes per 15 minutes; a right password no longer clears second-factor failures; new brute-force policies allow 5 second-factor failures (#725).
- An organization holds at most 200 pending invitations and invites at most 50 new addresses per hour; these and the per-recipient limit are configurable under `mail_limits` (#777).
- The confirmation page of an e-mailed link names the account and the address it acts on (#776).
- Password recovery for unverified addresses resets only the password of the account holding the address and is recorded in the threat model as an accepted risk (#731).
- Sealed secrets are bound to their row as well as their column, so a value copied between rows no longer opens (#798).
- Headless logins start only from the client's web origins and cannot be resumed through identity provider brokering or e-mailed links (#773).
- Tenant document imports hash plain passwords for at most 50 users over all their realms (#741).
- Full-scope tokens no longer carry `account` roles or the `account` audience unless the client's role scope maps them; composites, service account role mappings and bound client scopes can hand `account` roles to a client only when a realm admin sets them (#742).
- Only role mappers write into the claims the server reads roles from (`realm_access`, `resource_access`, a configured roles claim): other mappers targeting them are refused when saved and ignored in tokens, and `role_rename` may not rename a role to another role's name (#767).
- Imports through the admin API hold no database transaction while they read their document and hash its passwords; the caller is authorized before and again when the import is written (#741).
- LDAP: users created into a writable directory (registration, first broker login, admin API) get their entry only after the realm's checks, the directory is asked for the name first, and the entry is removed when the realm does not keep the user (#805).
- The purge removes expired rows in batches of 1000, each in its own transaction, and checks its lease between them, so a large backlog no longer fails every round (#799).

## 0.1.0 - 2026-11-16

The first release: an identity and access management server with Keycloak's concepts, rewritten
in Rust on tokio, with tenants above realms.

### What it does

- **OpenID Connect and OAuth 2.1:** authorization code with PKCE, client credentials, refresh
  tokens, the device grant, CIBA, token exchange, JWT bearer assertions and resource
  indicators; PAR, JAR, JARM, DPoP and mTLS-bound tokens; discovery, JWKS, userinfo,
  introspection, revocation and logout.
- **Clients that register themselves:** dynamic client registration, client policies and the
  FAPI 2.0 security profile.
- **SAML 2.0:** Kikkuroku as the identity provider of SAML service providers, and SAML
  identity providers to broker.
- **Signing in:**
  - login flows built from steps and conditions, with passwords, one-time codes, passkeys and
    WebAuthn, recovery codes and step-up;
  - registration, e-mail verification, password reset and required actions;
  - login pages themed per realm and per organization, in the users' languages.
- **Users from elsewhere:** brokering through OpenID Connect, OAuth 2.0 and SAML providers;
  LDAP and Active Directory federation, with group memberships translated by table and pattern.
- **Tenants and organizations:** tenants above realms, isolated by PostgreSQL row-level
  security, with request rates and quotas per tenant; organizations inside a realm for B2B.
- **Authorization Services** for clients acting as resource servers, without user-managed
  access (UMA).
- **APIs:**
  - the admin API `/admin/v1` and the account API `/account/v1`, described by OpenAPI 3.1
    (`kc-server openapi`);
  - realm and tenant documents to export, import and keep in git (`kc-server export`,
    `import`, `schema`).
- **Extensions:** WebAssembly components written in Rust, JavaScript, Scala or any language
  with component tooling, run sandboxed with memory, time and network limits.
- **Operations:**
  - stateless instances behind a load balancer, with rolling upgrades;
  - Prometheus metrics and OpenTelemetry traces;
  - secrets sealed at rest with key files, Vault or OpenBao, AWS KMS, Google Cloud KMS or
    Azure Key Vault;
  - a container image, a Helm chart and systemd units (`deploy/`).
- **Coming from Keycloak:** an optional compatibility profile (the `keycloak-compat` feature)
  with Keycloak's admin REST API, the import of Keycloak realm exports and Keycloak-shaped
  tokens per client. What differs from Keycloak, stage by stage:
  [docs/migration](docs/migration/README.md).

### Known limitations

- No external security review has been done yet.
- The OpenID conformance suite has not been run against this release, and no profile is
  certified.
- There is no admin console: realms are managed through the admin API, the `kc-server`
  commands and documents.
- Keycloak's deprecated and legacy features are not ported, nor is user-managed access (UMA).

### Artifacts

- `kc-server` as a static binary for Linux on amd64 and arm64, with `SHA256SUMS`.
- The container image `ghcr.io/kikkuroku/kikkuroku:0.1.0` for both architectures, with an SBOM
  and provenance attached.
- The Helm chart `kikkuroku-0.1.0.tgz`, also at `oci://ghcr.io/kikkuroku/charts/kikkuroku`.
- The OpenAPI documents of the admin and the account API, and the JSON Schemas of the
  configuration and of realm documents.
