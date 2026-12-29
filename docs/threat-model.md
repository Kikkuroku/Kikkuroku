---
title: "Threat model"
---

One entry per surface (M22 in `ROADMAP.md`); how the server stands against RFC 9700 is in
[security-checklist.md](security-checklist.md). An entry names what crosses the surface, what is
defended and against whom, each threat with what stops it and what shows it does, and what
remains open. Entries so far: WebAssembly components, OAuth endpoints, login pages, the admin
API, LDAP, brokering, SAML, secrets at rest.

## WebAssembly components

Components run in the server's process, in wasmtime (`kc-wasm`,
[m24-wasm-extensions.md](migration/m24-wasm-extensions.md)). There are two kinds:

- **The operator's** (`components.directory`). They are trusted like configuration, and
  sandboxed all the same.
- **Realms'** (`components.realms.enabled`). Any tenant's realm administrators upload them, so
  they are hostile code. Their author controls the module's bytes, everything `describe`
  answers, every answer, how long a call takes and what it sends.

### What crosses

| From the component | Read by |
|---|---|
| The module's bytes | wasmtime's compiler (off the async threads) and the linker |
| `describe`: name, version, points, settings schemas, hosts | `Component::load`, which compiles the schemas |
| Answers: claims and audiences, an account, a verdict, an HTTP answer, a step's decision with its page and state | the adapters in `kc-wasm`, the server's routes, the flow engine and the theme |
| Imports: log lines, HTTP requests | the host's `log` and `http` |
| Traps, standard error | the error of the call |

Into the component go:

- its settings, secret ones included;
- the subject of a token (the user, attributes, session notes), a brokered identity, a value, or
  an event;
- requests to its routes, which anyone may send;
- a login's user (never credentials) and the fields submitted to a step's page.

### Assets

- **The host process.** One process serves every tenant, so its availability is shared.
- **Other tenants' and realms' data,** keys and sessions.
- **The server's origin.** Its cookies and its login pages.
- **The networks behind the server.**
- **Logs and metrics.**
- **What a realm hands its components.** Their secret settings and users' data are theirs to see
  by design.

### Threats

| Threat | Mitigation | Shown by |
|---|---|---|
| Tampered components | <ul><li>Components installed by reference are pinned by the digest of their manifest, which is checked, and its Wasm layer by its own.</li><li>Registries are reached over `https` unless the operator marks one `insecure`, and redirects stay within the scheme.</li><li>Pulled components are at most 64 MiB, kept in memory, and pulled again by every start.</li><li>Registry credentials are references to files or variables.</li></ul> | `component_references` tests; `pull` unit tests |
| Escaping the sandbox | <ul><li>wasmtime with Cranelift; host code without `unsafe` (`unsafe_code = "forbid"`).</li><li>The GC, typed function references and exception handling proposals are on, for languages compiled to Wasm GC: wasmtime's copying collector is part of what the sandbox relies on.</li><li>WASI without files, environment, sockets or name lookups.</li><li>The server's interfaces are the only ones linked; a component importing anything else is refused when loaded.</li></ul> | `kc-wasm` tests; `component_load` fuzz target |
| CPU exhaustion | <ul><li>A CPU budget per call in epoch ticks; the call yields to tokio at every tick.</li><li>A wall time around the whole call, and slots bounding concurrent calls.</li><li>A realm's call waits for a free slot at most `components.realms.queue_millis` (250 ms) and then fails as unavailable: callers wait with their database transaction open. At most `components.realms.waiting` (16) calls wait, more fail at once, so realms' components hold at most `concurrency` + `waiting` pooled connections, which startup checks against the pool (a warning).</li><li>Mappers and validators, which have no HTTP to wait for, end after `components.realms.mapping_wall_millis` (500 ms).</li><li>A tenant's share (`limits.extension_concurrency`, `extension_cpu_millis`, `extension_memory_mib`): its calls hold slots of its own besides the runtime's, and run with its CPU and memory, never more than the runtime's.</li><li>The host's own work on an answer is linear in its size: claims are replaced in one step, headers are bounded, and settings schemas match regular expressions with the linear-time `regex` engine (no lookaround or backreferences).</li></ul> | `kc-wasm` tests (`loop`, `share`); `settings` tests (a backtracking pattern over 100,000 characters); `realm_components::limits` tests; `realm_components::pool::components_that_never_answer_leave_connections_to_other_tenants` |
| Memory exhaustion | <ul><li>A memory limit per call: its linear memories (a component may have four) and its garbage-collected heap are counted together, and growing any of them past what is left traps.</li><li>Components compiled to Wasm GC (Scala) allocate on a garbage-collected heap, one per slot, counted in the same limit: a call keeping more alive traps, and the next one runs.</li><li>Calls hold at most concurrency × memory; the pooling allocator bounds instances and tables per component (16 tables of at most 20,000 elements, outside the memory limit).</li><li>A call holds at most 1,024 host resources (WASI streams and pollables) at once.</li><li>A settings schema is at most 64 KiB, with at most 32 regular expressions of 64 KiB each, compiled and while matching.</li></ul> | `kc-wasm` tests (`allocate`, `the_garbage_collected_heap_is_bounded_by_the_memory_limit`, `budget`, `host`: two memories of 6 MiB against 8 MiB); `settings` tests |
| Costly compilation | <ul><li>Modules are size-limited (8 MiB for realms by default).</li><li>An upload asks the tenant's quota of module bytes before anything compiles.</li><li>Compiling runs on the blocking pool, bounded by `components.realms.concurrency`; one tenant compiles in at most half of those slots (always in one), waits for a slot at most the realms' wall time, and holds it until the compilation ends, also when the request is gone.</li><li>Compiled modules are cached by SHA-256 hash. Modules only inspected (uploaded, described, imported) are kept apart from the modules installations run, so uploads never push a running module out.</li></ul> | admin API tests (`uploads_past_the_quota_of_module_bytes_compile_nothing`); `components::realm` tests (`compiling`, `modules`) |
| Crashing the host with an answer | <ul><li>Answers are data, checked before use: statuses in 100-599, bodies within the HTTP limit.</li><li>At most 64 headers in a route answer and in an outbound request.</li><li>Header names and values must be valid; claims must be a JSON object; e-mail addresses are parsed.</li><li>The server builds header maps with `try_append`, so the limit of `http`'s header map is an error, not a panic.</li></ul> | `route` and `outbound` tests; `routes::components` tests (40,000 header names); `component_calls` fuzz target |
| Requests into private networks (SSRF) | <ul><li>Only hosts declared in `describe` (at most 64, of a DNS name's length) or set by whoever installs the component, through the installation setting a declared `{setting}` names. A realm's installation sets hosts only for its own components, which still reach only public addresses over `https`.</li><li>`https` only; no redirects, no proxy.</li><li>The resolver hands out public addresses only, and the client connects to the address that was checked.</li><li>IPv6 addresses must be global unicast (`2000::/3`) outside protocol assignments (Teredo included) and documentation.</li><li>NAT64 (`64:ff9b::/96`) and 6to4 (`2002::/16`) addresses count by the IPv4 address they embed.</li></ul> | `kc_net` address tests, with a property test of every IPv4 address in its IPv6 forms; `outbound` tests; `kc-wasm` and server route tests; `component_calls` fuzz target |
| Settings schemas reaching out | <ul><li>`$ref` and `$schema` outside the schema are not resolved, whatever features the `jsonschema` crate is built with: a schema reads no file and sends no request.</li></ul> | `settings` tests; `component_schema` fuzz target |
| Taking over the server's origin | <ul><li>Route answers keep only headers about the body, caching, redirects, challenges, CORS without credentials, and `x-` headers.</li><li>`x-` headers a reverse proxy acts on instead of passing them on are dropped: `X-Accel-*`, `X-Sendfile*`, `X-LIGHTTPD-*`, `X-LiteSpeed-*`, `X-Reproxy-*` and `X-Forwarded-*`, so an answer cannot make the proxy serve one of its internal locations or files.</li><li>Every answer gets `Content-Security-Policy: sandbox; default-src 'none'` and `X-Content-Type-Options: nosniff`.</li><li>Requests reach the component without `Cookie` or `Authorization`, with the token's subject instead.</li></ul> | `routes::components` tests; server route tests |
| Forged or flooding logs | <ul><li>At most 32 log lines per call, each cut at 1,024 characters with control characters escaped.</li><li>Failure messages, trap causes and standard error (4 KiB) are cut and escaped the same way.</li><li>Names and versions are one line of at most 128 characters.</li></ul> | `text` and `described` tests |
| Leaking secret settings | <ul><li>Secret settings are write-only in the admin API and sealed at rest.</li><li>Errors of settings checks name paths, never values.</li></ul> | `settings` tests; admin API tests; `component_schema` fuzz target |
| Crossing tenants | <ul><li>Every call has a store of its own, with its tenant.</li><li>Installations are found with the request's transaction, under row-level security.</li><li>Modules are stored per realm by hash; compiled code is shared only between identical modules.</li><li>Realms' metric labels appear only with `telemetry.realm_labels`.</li></ul> | storage conformance suite; server tests |
| Letting users through | <ul><li>A required action completes only on `completed`, and a failing one fails the login.</li><li>A step passes only on `success`; a failure, trap or timeout, or a page or state beyond the limits, fails the login with a server error.</li><li>Wrong answers (`failed`) count as failed second factors for brute-force detection, so a step guessing codes locks the account like OTP does.</li></ul> | `kc-authn` `component_steps` tests; `kc-wasm` `authenticator` tests |
| Markup on the login pages | <ul><li>A step describes its page as data; the theme's `component` template shows it, every text escaped.</li><li>Field names are 1 to 64 ASCII letters, digits, `_`, `-` or `.`.</li></ul> | `component_pages` rendering tests; `page` tests |
| Growing sessions through steps | <ul><li>A step keeps at most 32 entries of 1,024 characters; a page has at most 16 fields, 64 options to a select and 1,024 characters to a text.</li></ul> | `state` and `page` tests |
| Replacing the server's steps | <ul><li>Before a flow runs, only the steps the server's registry lacks are looked up among the realm's installations, so a realm's component never stands in for a built-in step; required actions likewise.</li><li>Installations cannot take the names of the server's flow steps and required actions.</li><li>A step whose installation is gone or disabled fails the login.</li></ul> | `kc-authn` `realm_steps` tests; `realm_components::admin` and `realm_components::steps` tests |
| Steps reading what is not theirs | <ul><li>The user goes in without credentials.</li><li>The server checks the page's form token and drops it before any step sees the form.</li></ul> | `translate` tests; the server's `component_steps` test, whose component refuses forms carrying the token |
| Forging tokens | <ul><li>Mappers cannot set reserved claims (`iss`, `aud`, `exp` and the others in `RESERVED_CLAIMS`).</li><li>ID tokens and userinfo keep the user's own `sub`; an access token's `sub` comes from the realm's mappers.</li><li>A component shapes only its realm's tokens, which are signed with its realm's keys.</li></ul> | `token::claims` tests |

The analysis behind this entry found and fixed the following. Each answer was something a
component could send.

- **Route answers with more than 32,768 distinct header names panicked** the request's task in
  `http`'s `HeaderMap` (`FromIterator`). An outbound request with as many headers did the same.
- **The headers dropped from route answers were a deny list.** It let through headers that act
  on the server's whole origin, not on the answer:
  - `NEL` with `Report-To` or `Reporting-Endpoints` would have made browsers report requests to
    the server, other tenants' action-token links included, to a collector of the component's
    choosing;
  - `Clear-Site-Data` would have signed users out of every tenant;
  - `Alt-Svc` could send browsers to another server for the origin.

  An allow list replaced it.
- **The IPv6 check was a deny list as well.** It let through:
  - NAT64 addresses (behind DNS64, any name resolves into `64:ff9b::/96`, which the translator
    leads to private IPv4 addresses);
  - 6to4, site-local (`fec0::/10`) and IPv4-compatible addresses.
- **Mapped claims were added one at a time, each rebuilding the map,** so 100,000 claims took
  minutes of a worker thread.
- **Settings schemas used `fancy-regex`,** which backtracks (bounded only by a step limit), with
  no limit on the number or size of compiled patterns.
- **Log lines and failure messages were written as received:** whole lines could be forged in the
  plain log format, and each of 32 lines could be as large as the component's memory.

### Fuzzing

Three fuzz targets cover the boundary ([testing](testing.md#fuzzing)):

- **`component_schema`** reads settings schemas.
- **`component_calls`** has a component answer whatever the fuzzer chooses, at every extension
  point, and checks that the host takes exactly the valid answers. It also checks that no
  request reaches an address the server does not reach.
- **`component_load`** loads arbitrary and mutated modules.

### Open

- **Noisy neighbours by default.** A tenant's share of the slots is unlimited unless the server's
  `limits` or the tenant's own set `extension_concurrency`; until then a tenant flooding its
  routes makes other tenants' calls fail as unavailable once they waited
  `components.realms.queue_millis` for a slot. The share bounds a tenant's calls on each
  instance, not across instances.
- **Calls inside the request's transaction.** Flow steps, required actions, mappers and
  validators of realms run while the request's database transaction is open; only routes
  release it first. A flow step or required action that waits (for its HTTP request, or on a
  WASI clock) keeps one pooled connection for its wall time. Running and waiting calls hold at
  most `components.realms.concurrency` + `waiting` connections (24 of a pool of 40 by default);
  a pool not larger than that can still be held by one realm's calls. With the cache off, reading
  a tenant's share takes a second connection the bound does not count.
- **Compilations a tenant pays nothing for.** A module that does not load is never stored, so
  it never counts against `extension_module_bytes`: a realm administrator can keep its tenant's
  compile slots busy with broken modules. The tenant's part of the slots bounds what that takes
  from the others; with `components.realms.concurrency = 1` there is nothing to divide.
- **Redirects.** Route answers may redirect anywhere (`Location`): an open redirect on the
  server's domain, which components need for flows of their own.
- **Answers bounded only by the component's memory.** Large claims, attributes, verdict messages
  and route bodies within the HTTP limit shape only the component's own realm.
- **wasmtime's own vulnerabilities.** Keeping it current is part of the supply-chain work in M22.
- **Who published a component.** A digest proves the bytes are the ones pinned, not who built
  them. Signatures (cosign) come with the supply-chain work of M22.

## OAuth endpoints

The authorization endpoint (with pushed requests and request objects) and the token endpoint
of every realm (`kc-oidc`, [m6-oidc.md](migration/m6-oidc.md),
[m17-registration-policies.md](migration/m17-registration-policies.md),
[m18-grants.md](migration/m18-grants.md)). The entry follows the threats of RFC 9700, the
OAuth 2.0 Security Best Current Practice.

### What crosses

| From | Read by |
|---|---|
| Authorization requests: query parameters, pushed requests, request objects (signed or encrypted JWTs) | `authorize::request`, `authorize::object`, the login service |
| Token requests: grant parameters, client authentication (secrets, assertions, TLS client certificates), DPoP proofs | `grant::*`, `client_auth`, `dpop` |
| Codes, refresh tokens, device and backchannel codes, assertions of identity providers | the grants, which take them from single-use entries or verify them |

Out of it go authorization responses (to the redirect URI, by query, fragment, form post or as a
signed JWT) and tokens.

### Assets

- **Users' accounts and sessions** at every client of the realm.
- **Tokens:** access, refresh and ID tokens, and the codes they are exchanged for.
- **Clients' credentials.**
- **The server's origin and its login pages,** which every tenant's users trust.

### Threats

| Threat (RFC 9700) | Mitigation | Shown by |
|---|---|---|
| Insufficient redirect URI validation (4.1) | <ul><li>Redirect URIs match exactly, as parsed URLs; no wildcards. A loopback redirect URI of a native app matches on any port, the exception the BCP allows.</li><li>An unregistered redirect URI or an unknown client is shown an error page; nothing is redirected.</li><li>Dynamically registered clients' redirect URIs are checked by client policies (`SecureClientUris`).</li></ul> | `authorize::redirect` tests; `authorize::request::untrusted_clients_and_redirects_are_shown_not_redirected`, `native_apps_name_the_port_they_listen_on`; `client_policy` tests |
| Credential leakage via `Referer` and browser history (4.2, 4.3) | <ul><li>Only the code flow: no tokens in front-channel URLs.</li><li>Login pages send `Referrer-Policy: same-origin` and load nothing from other origins.</li><li>Codes are single-use and live 60 s by default.</li></ul> | `browser::browsers_sign_in_and_clients_exchange_the_code` |
| Mix-up (4.4) | <ul><li>Every authorization response carries `iss` (RFC 9207); discovery says so.</li><li>Each realm has its own issuer and endpoints.</li></ul> | `authorize::response` tests; `oidc::discovery_describes_the_realm` |
| Authorization code injection, CSRF (4.5, 4.7) | <ul><li>PKCE with `S256` only, required for public clients and, by default, for every new client; `plain` is refused, and so is a challenge or a `dpop_jkt` that is no SHA-256 digest.</li><li>A code is bound to its client and redirect URI, and to the DPoP key its request named (`dpop_jkt`).</li><li>A code presented again revokes the refresh token family its first redemption started, under every refresh token policy: a refresh token whose family its client session no longer keeps is refused. Access tokens of that redemption live until they expire.</li><li>A code and a refresh token yield tokens for the scopes and the `acr` of their own authorization, whatever the same client was authorized for in the session since.</li></ul> | `pkce` tests; `authorize::request::public_clients_need_pkce`; `grants::authorization_code_is_exchanged_once_with_pkce`, `codes_with_dpop_jkt_need_a_proof_of_that_key`; `refresh_rotation::a_replayed_code_ends_its_reusable_refresh_tokens_too`; `grant_scopes` tests |
| PKCE downgrade (4.8) | <ul><li>A `code_verifier` for a code issued without a challenge is refused.</li></ul> | `pkce` tests |
| Access token leakage at and misuse by resource servers (4.9, 4.10) | <ul><li>Sender-constrained tokens: DPoP (RFC 9449) and certificate-bound tokens (RFC 8705), required per client.</li><li>Audience restriction with resource indicators (RFC 8707).</li><li>DPoP proofs are single-use, also those of requests that failed, at the token, revocation, logout, pushed request, userinfo and provider tokens endpoints.</li><li>Userinfo and introspection answer with the scopes the presented token carries, so a token narrowed on refresh tells no more than it was narrowed to.</li></ul> | `dpop` and `mtls` tests; `dpop::proofs_name_their_key_and_are_used_once`; `resources` tests; `introspection::narrowed_tokens_answer_with_their_own_scopes_only` |
| Open redirectors (4.11) | <ul><li>Errors before the client and its redirect URI are known show a page.</li><li>Logout redirects only to registered post-logout redirect URIs.</li></ul> | `authorize::request::untrusted_clients_and_redirects_are_shown_not_redirected`; `logout::request::redirects_need_a_client_and_an_exactly_registered_uri` |
| 307 redirects (4.12) | <ul><li>Sign-in pages redirect with `303 See Other`, never `307`. The only `307` sends a tenant's alias domain to its canonical domain, the same tenant.</li></ul> | `browser::browsers_sign_in_and_clients_exchange_the_code` |
| TLS-terminating proxies (4.13) | <ul><li>Forwarded headers count only from trusted proxies; client certificates only from a trusted proxy's header.</li></ul> | `proxies` tests (`untrusted_peers_are_the_client_whatever_they_forward`); `mtls` tests |
| Refresh token protection (4.14) | <ul><li>Refresh tokens are bound to their client and client session, and to the DPoP key of public clients.</li><li>Public clients' refresh tokens that no key binds always rotate; rotation is per token family.</li><li>A rotated token presented again revokes its family.</li></ul> | `rotation` tests; `refresh_rotation` tests; `concurrency::client_sessions` |
| Assertions of identity providers (JWT bearer grant, RFC 7523) | <ul><li>An identity provider's assertion is exchanged once, unless the provider is configured to allow replays.</li></ul> | `jwt_bearer::assertions_are_exchanged_once_unless_the_provider_allows_replays` |
| Prompt flooding through backchannel authentication (CIBA) | <ul><li>A client has one request pending per user; another is `access_denied` until the user decided, the request expired or it was withdrawn, and the authentication device is not called for it.</li></ul> | `grants::a_client_has_one_backchannel_request_pending_per_user` |
| Tokens made from tokens (token exchange, RFC 8693; the `uma-ticket` grant) | <ul><li>The new token keeps to the organizations the login behind the subject token chose, whatever the request's `scope` says; so do the refresh tokens of an exchange.</li><li>A delegation stays one: a plain exchange refuses delegated tokens, and a requesting party token made from one names the same delegate in `act`.</li><li>Public clients get no token from another client's token.</li><li>The new token stays within the scopes of the subject token's grant, also for scopes that `scope` claims never show.</li><li>A resource server's policies judge the client that gets the answer: a client in the audience of another client's token is granted only what both are.</li></ul> | `organizations` and `exchange_scopes` tests; `uma_ticket::client_policies_judge_the_client_that_gets_the_answer`; `uma_ticket::requesting_party_tokens_keep_to_the_organizations_of_the_subject_tokens_login`, `requesting_party_tokens_keep_naming_the_delegate_who_acts`, `public_clients_ask_with_their_own_tokens_only` |
| Client impersonating a resource owner (4.15) | <ul><li>Service accounts are users of their own, with ids no other user has; `sub` of a client credentials token is the service account.</li></ul> | `oidc::client_credentials_tokens_can_be_introspected_and_revoked` |
| Clickjacking (4.16) | <ul><li>`X-Frame-Options: SAMEORIGIN` and `frame-ancestors 'self'` by default, per realm.</li><li>Answers other than pages: `frame-ancestors 'none'`.</li></ul> | `browser::browsers_sign_in_and_clients_exchange_the_code`; `admin::answers_are_not_sniffed_framed_or_fetched_over_http_again` |
| Implicit grant, resource owner password credentials (2.1.2, 2.4) | <ul><li>Neither is implemented: `response_type` is `code` only, and the password grant is unknown.</li></ul> | `authorize::request::protocol_errors_go_back_to_the_client` |
| Client authentication | <ul><li>Secrets are stored hashed, so `client_secret_jwt`, which needs them in plain text, is not offered.</li><li>`private_key_jwt`, `tls_client_auth` and `self_signed_tls_client_auth`; client assertions are single-use, also those of requests that failed after authenticating.</li><li>Certificate headers count only from `http.proxies.trusted`.</li></ul> | `client_auth` tests; `oidc::private_key_jwt_clients_authenticate_with_remote_keys` (a replayed assertion is refused); `mtls` tests |

The analysis behind this entry found and fixed the following.

- **Refresh tokens of public clients could be neither sender-constrained nor rotated**: the
  realm's default policy (`Reusable`) applied to them, against 4.14's MUST (#578).
- **Presenting a rotated refresh token again only refused it,** so a thief who refreshed first
  kept going (#578).
- **Rotation kept one chain per client session,** and every completed authorization reset it:
  two tabs, or a silent renewal, made the earlier chain stale. Rotation is per family now (#578).
- **A replayed authorization code left the tokens of its first redemption valid** (4.5, RFC 6749
  section 4.1.2) (#580).
- **Loopback redirect URIs of native apps matched on their registered port only,** although
  RFC 8252 requires any port (#581).
- **The code exchange required `redirect_uri` even when the authorization request left it
  out,** and compared it as text (#582).
- **Authorization request parameters had no length limits:** an anonymous request stored up
  to 2 MiB with its login for the realm's login timeout, signed it into the restart cookie and
  echoed `state` in the redirect. Requests and their parameters are bounded now, and the form
  endpoints read at most 64 KiB (`authorize::limits` tests,
  `http::protocol_endpoints_refuse_oversized_bodies`) (#715).

### Open

- **Backchannel authentication names users.** A CIBA client learns from `unknown_user_id`
  which usernames and e-mail addresses exist, as the specification prescribes; and several
  CIBA clients can each keep one prompt pending for the same user, as nothing counts a
  user's pending requests across clients. Both take a confidential client with the CIBA
  grant.
- **Request objects without a `jti` can be replayed until they expire,** within the hour
  they may live at most. One that names a `jti` is taken once, and pushed requests are
  single-use; `jti` is not required of clients.
- **Confidential clients without PKCE.** PKCE is required of public clients and, by default
  (`require_pkce` on), of every new client; a confidential client whose admins turned it off
  relies on its client authentication and the OpenID Connect `nonce` against code injection, as
  4.5.3 allows.
- **Malicious clients as redirectors.** A client registered with a phishing redirect URI can use
  the server's error redirects to send users there (4.11.2). Anonymous dynamic registration
  takes requests from trusted hosts only, none by default; otherwise registering needs an
  initial access token an administrator handed out. Client policies (`SecureClientUris`) decide
  which redirect URIs registration takes.

## Login pages

The pages of browser logins and their form posts: the flows and their steps, required actions,
e-mailed action links, logout confirmation (`kc-login`, `kc-authn`, `kc-theme`, the server's
`routes::login`; [m7-browser-login.md](migration/m7-browser-login.md),
[m13-webauthn.md](migration/m13-webauthn.md), [m11-email.md](migration/m11-email.md)).

### What crosses

| From | Read by |
|---|---|
| Form posts: credentials, codes, WebAuthn assertions, profile fields, the page's form token | the flow engine and its steps, required actions |
| Cookies: `KC_BINDING` (the browser), `KC_IDENTITY` (single sign-on), `KC_RESTART`, `KC_LOCALE` | the login service |
| Links: e-mailed action tokens, `kc_action`, locale switches | `kc_login::action`, the login service |
| Request headers: `Origin`, `Sec-Fetch-Site`, `Host`, forwarded addresses | the server's routes |

Out of it go pages (rendered by the realm's theme), redirects to clients, and e-mails.

### Assets

- **Users' credentials and accounts,** and their sessions at every client.
- **Users' trust in the realm's pages**: what the pages show and where they send.
- **Users' availability**: lockouts and limits work against the user they protect.

### Threats

| Threat | Mitigation | Shown by |
|---|---|---|
| Cross-site form posts (CSRF) | <ul><li>Every form carries a token, an HMAC of the session and the page shown, keyed with the browser's binding secret: a token of another browser or session is refused, one of an earlier page shows the current page again.</li><li>A post whose `Origin` is not the realm's, or whose fetch metadata is not same-origin, is dropped; a request with neither (not a browser) is judged by its token alone.</li><li>Logout confirmations and action link confirmations are checked the same way.</li><li>An `id_token_hint` alone ends no session: logout skips the confirmation only for the browser that holds the session a hint names, and never for an expired hint.</li><li>The headless API answers only logins it started, for clients that still allow headless login; logins with pages are never answered there. Every answer carries the token of the challenge it answers, checked like a page's form token, and a request naming an origin is answered only for the web origins of the login's client.</li></ul> | `browser::answers_need_the_realm_s_origin_and_the_page_s_token`; `headless_transport` tests; `step` tests (`tokens_of_other_browsers_or_sessions_are_forged`, `forms_of_earlier_pages_are_stale`); `login_actions::forms_with_tokens_the_session_did_not_issue_are_refused`; `logout::logout_without_a_hint_asks_for_confirmation` |
| Session fixation, logins carried to another browser | <ul><li>A login continues only in the browser holding its binding secret (32 random bytes, stored hashed).</li><li>Each new single sign-on session gets a new identity secret.</li></ul> | `browser_login::answers_from_another_browser_are_refused`, `single_sign_on_cookies_open_only_the_session_holding_their_secret` |
| Stolen or injected cookies | <ul><li>Every cookie is `HttpOnly`, `SameSite=Lax`, and `Secure` over https.</li><li>Tenants on hosts of their own get `__Host-` cookies per realm; on a shared host, `__Secure-` cookies on the realm's path, also for a tenant with a domain of its own that is reached by path on the server's host.</li></ul> | `cookies` tests (`own_https_hosts_get_host_cookies_per_realm`, `shared_hosts_scope_cookies_to_the_realm_path`, `requests_on_a_shared_host_get_path_cookies_whatever_the_tenant_owns`); `domains::tenants_reached_by_path_keep_their_cookies_apart_on_a_shared_host` |
| Script injection into the pages | <ul><li>Templates escape every value; the one exception is the QR code the server draws.</li><li>`script-src` allows the page's nonce only (and the hashed WebAuthn script), `style-src 'self'`, `object-src 'none'`, `base-uri 'none'`.</li><li>Realms style pages with typed settings only (a colour is `#` and six hex digits); their images are typed by their bytes and served with `nosniff` and a sandboxing CSP. Step components describe pages as data.</li></ul> | `rendering::login_pages_are_localized_and_escaped`, `form_post_responses_carry_escaped_fields`; `component_pages::component_pages_show_their_texts_escaped_with_typed_fields`; `csp::pages_allow_only_their_own_scripts_and_styles`; `browser::passkey_login_pages_allow_only_the_hashed_webauthn_script`, `login_pages_show_the_realm_s_logo_and_panel_picture_from_its_resources`; `theme::colours_are_a_hash_and_six_hex_digits_kept_lowercase` |
| Clickjacking | <ul><li>`X-Frame-Options: SAMEORIGIN` and `frame-ancestors 'self'` by default, on pages and redirects.</li></ul> | `browser::browsers_sign_in_and_clients_exchange_the_code`; `csp` tests |
| Open redirects | <ul><li>Redirect URIs match exactly (loopback ports aside); post-logout redirect URIs need a client and match exactly.</li><li>A restarted login runs the authorization request's checks again; locale links are built from the issuer; an execute-actions link returns only to one of the client's redirect URIs.</li></ul> | `redirect` tests; `logout::request::redirects_need_a_client_and_an_exactly_registered_uri`; `action_links::execute_actions_links_run_the_actions_and_link_back`; `browser::users_pick_the_locale_of_the_login_pages` |
| Account enumeration | <ul><li>Unknown and known users get the same pages; an unknown user still costs one Argon2 check.</li><li>The organization identity-first step looks up no account: it routes on the typed e-mail domain and the organization the request names only.</li><li>Disabled users learn it only with their password; credential resets look the same for every name.</li></ul> | `identity_first::unknown_names_are_answered_like_known_ones`, `organization_login::known_accounts_get_the_answer_unknown_names_get`, `disabled_users_learn_it_only_with_their_password`; `reset_credentials::unknown_names_and_users_without_an_address_see_the_same_page`; `webauthn::passkey_pages_after_a_username_look_the_same_for_every_name` |
| Password guessing | <ul><li>Brute-force protection per user: temporary and permanent lockouts, quick-login checks, a limit on second-factor failures across logins.</li><li>Answers for one user are checked one at a time on every instance: of answers sent at once all but one fail with 503 before they are checked, so parallel guesses are not checked against a failure count that misses each other.</li><li>A locked user's answers are refused at every step that checks a credential, without checking or counting them; a disabled user is never signed in, whatever the flow.</li><li>A right password does not clear a failure record that holds second-factor failures, and new brute-force policies lock a user for good after 5 of them.</li><li>One-time codes (OTP, recovery codes, the answers of component steps) have a limit of their own, also with brute-force protection off: 5 wrong codes per user in 15 minutes, counted in the tenant's store across logins and instances; then codes are refused unchecked, answered like a wrong code.</li></ul> | `brute_force` tests; `lockouts::wrong_one_time_codes_run_out_whatever_the_realm_counts`; `lockouts` tests, `locked_out_users_are_refused_even_the_right_code`, `lockouts::parallel_answers_for_one_user_take_turns`; `recovery_codes::locked_out_users_are_refused_even_a_right_code`; `component_steps::locked_out_users_answers_do_not_reach_the_component`; `disabled_users::disabled_users_are_not_signed_in_whatever_the_flow`; `browser_flow::brute_force_locks_out_even_correct_passwords` |
| Replayed or forged second factors | <ul><li>TOTP codes are single-use (the time step must advance) unless the realm allows reuse; recovery codes are single-use and stored hashed.</li><li>WebAuthn: challenge, origin, RP ID hash, user presence and, as the policy asks, user verification are checked; signature counters that go back are refused by default.</li><li>A policy naming acceptable authenticator models (AAGUIDs) registers only authenticators whose attestation certificate chains to an attestation root the policy lists; an AAGUID on the authenticator's own word (`none`, self attestation, an unlisted certificate) is refused, and such a policy without roots cannot be saved.</li></ul> | `otp::totp_codes_are_single_use_unless_reusable`; `trust` tests (`an_aaguid_on_the_authenticators_own_word_is_not_listed`); `recovery_codes::codes_are_shown_once_and_stored_after_confirmation`; `webauthn` tests (`foreign_origins_browser_errors_and_cloned_keys_are_refused`, `required_user_verification_is_enforced`, `a_key_another_user_registered_is_refused`) |
| Stolen or replayed e-mailed links | <ul><li>Action tokens are signed, expire, and are used once (their id is kept until they expire).</li><li>A link for an address that changed meanwhile no longer works; reset and verification links need their login, and a browser that does not hold it is asked first.</li><li>Links point at the issuer, never at the request's `Host`.</li></ul> | `action_links` tests (`verification_links_continue_the_login_in_the_same_browser`, `tampered_links_are_refused`, `links_opened_elsewhere_ask_first_and_leave_the_login_where_it_was`, `links_for_an_address_that_changed_meanwhile_no_longer_work`) |
| Skipping the second factor | <ul><li>A credential reset asks a user with a second factor for it after the e-mailed link and before the new password, and never removes it: reading the user's mail is not enough.</li><li>A conditional second factor runs when the user has one of its alternatives, not only when they have all of them.</li></ul> | `reset_credentials::users_with_a_second_factor_prove_it_before_choosing_a_password`; `mail_flows::resets_ask_for_the_second_factor_before_a_new_password`; `conditions::user_configured_condition_needs_every_required_step_else_one_alternative` |
| Host header injection | <ul><li>Issuers and links come from `http.public_url` and the tenant's stored domains; `Host` only selects the tenant, and `X-Forwarded-Host` is not read.</li><li>A tenant's own domain serves that tenant only: the `/t/{tenant}` routes of any other tenant answer `404` there.</li><li>Client addresses come from forwarded headers of trusted proxies only.</li></ul> | `tenancy` tests (`issuers_use_the_canonical_domain_when_there_is_one`); `domains::redirecting_aliases_send_browsers_to_the_canonical_domain`, `a_tenants_own_domain_serves_no_other_tenant_named_by_the_path`; `proxies` tests |
| Skipping steps and required actions | <ul><li>Required actions run before any answer to the client; cancelling an application-initiated action leaves the user's own actions due.</li><li>Step-up asks for the missing level and fails when the flow cannot reach an essential one; only listed ways can be chosen with "try another way".</li></ul> | `application_actions::users_may_cancel_the_action_and_unknown_actions_are_errors`, `requested_actions_take_a_parameter_and_need_interaction`; `step_up` tests; `another_way::only_listed_ways_can_be_chosen` |

The analysis behind this entry found and fixed the following.

- **OTP and recovery codes were checked during a lockout.** Their steps counted failures but did
  not refuse a locked user, so a session already past the password could go on guessing codes,
  and a right code ended the lockout. Step components were affected alike.
- **Guesses sent in parallel counted as one failure,** and a right one among them signed in,
  while the user had no failure record: answers for one user now take turns
  (m5-sessions-events.md).
- **A disabled user could finish a flow** whose steps identify users without checking a
  credential, such as the username form alone.

### Open

- **Lockouts as denial of service.** Counting is per user; whoever knows a username can lock
  its account, permanently under a permanent policy. There is no throttling per address and no
  detection of guessing spread over many users; the tenant's request limit and the part of it
  one address gets (`limits.realm_requests_per_address`, where a realm rate is set) are the
  only rates.
- **Reset e-mails.** Each new login can send one; the human check (off by default, no vendor
  built in) is the defence against flooding a user's mailbox.
- **Links to new e-mail addresses.** Where a realm verifies addresses and enables
  `update-email`, a signed-in user can have a confirmation link sent to an address of their
  choice. A user gets one per 30 seconds, across logins and instances; there is no daily
  budget per user or realm, so many accounts (self-registration) still send many.
- **Session limits under concurrency.** Sessions are counted when the step runs and created when
  the login completes, so logins finishing at once can exceed a limit.
- **Framing.** A realm may remove both framing headers; the page's CSP sets no
  `frame-ancestors` of its own.
- **Shared hosts.** On a host shared by tenants, cookies are `__Secure-` and scoped by path, so
  a sibling subdomain can set them; the binding secret is not renewed at sign-in.
- **Login CSRF through e-mailed links.** A credential-reset link carries its login to the
  browser that confirms it, by design; a user tricked into confirming someone else's link and
  finishing it is signed in as that account.
- **Timing.** Unknown users cost one Argon2 check with the default parameters; users whose
  hashes are imported or federated take different times. No test measures it.
- **Clients' home links.** A client's `root_url` is not limited to `https`, though script
  schemes (`javascript:`, `data:`, `vbscript:`, `file:`) are refused in every URL of a client.

## Admin API

The REST API of realm, tenant and organization administrators and of operators (`/admin/v1`,
`kc-admin-api`; [m8-admin-api.md](migration/m8-admin-api.md),
[m9-export-import.md](migration/m9-export-import.md)), and what it sets in motion: the servers
realms name, which the server then connects to.

### What crosses

| From | Read by |
|---|---|
| Bearer access tokens with the `admin-api` audience, of the addressed realm, the tenant's admin realm or the system tenant's | `auth::bearer`, the authorizer and the escalation guards |
| JSON request bodies; realm, user and tenant documents in JSON or YAML | the representations, the document importer |
| Secrets: client secrets, identity provider secrets and keys, SMTP and LDAP passwords, components' secret settings | storage, which seals them |
| URLs and servers in settings: identity providers, clients' `jwks_uri` and back-channel URIs, SMTP and LDAP servers | the outbound adapters, at once for connection checks and later for logins and mail |

Out of it go representations, documents (exports), admin events, and requests to the servers
realms name.

### Assets

- **The realms' configuration,** which decides who signs in where and with which claims.
- **Admin roles:** an admin role is a key to every account it may manage.
- **Secrets the realms hold for other systems.**
- **The operator's network and the other tenants.**

### Threats

| Threat | Mitigation | Shown by |
|---|---|---|
| Forged, stolen or misdirected tokens | <ul><li>The token's unverified issuer only picks the realm that may have issued it: the addressed realm, the tenant's admin realm or the system tenant's; tenant and realm must be enabled.</li><li>The token must verify with that realm's keys, be unexpired, unrevoked, of an enabled client and user, of a live session, and carry the `admin-api` audience; its client must be bound to the issuing realm's `admin-api` scope (by id) when the request comes.</li><li>Admin roles are read from storage on every request, limited to the client's role scope unless it has full scope; organizations are administered with full-scope tokens only.</li></ul> | `authorization` tests (`requests_without_a_valid_token_are_unauthenticated`, `expired_misdirected_or_tampered_tokens_are_unauthenticated`, `tokens_reach_the_admin_api_only_while_their_client_has_its_scope`, `tokens_of_other_realms_are_rejected`, `disabled_clients_lose_access`); `tenants::suspended_tenants_lock_their_admins_out_until_resumed`; `organization_admins::only_full_scope_tokens_carry_the_administration` |
| Reaching other realms and tenants | <ul><li>Ids of other realms and tenants are not found; tenant routes take tokens of the tenant's admin realm, installation routes the system tenant's.</li><li>Unknown tenants and realms look like unauthenticated requests.</li></ul> | `authorization_matrix::ids_of_other_realms_and_tenants_are_not_found`; `authorization` tests (`the_tenant_admin_realm_administers_every_realm_of_its_tenant`, `operators_of_the_system_tenant_administer_every_tenant`, `unknown_tenants_and_realms_are_not_revealed_to_unauthenticated_callers`); `tenants::only_operators_manage_tenants` |
| Reading users or getting tokens through token previews | <ul><li>A preview needs sight of the client and of the user, by roles or fine-grained permissions.</li><li>It answers claims only: nothing is signed, stored or usable as a token, and no key is loaded.</li><li>It shows a claim whatever the user profile lets administrators see of the attribute behind it.</li></ul> | `token_preview` tests (`a_preview_needs_sight_of_the_client_and_of_the_user`, `a_preview_shows_claims_scopes_and_the_mappers_behind_them`) |
| Admins raising themselves | <ul><li>Every operation names the roles it needs.</li><li>Escalation guards: admin roles, and groups and composites carrying them, are handed out only by their holders; admins manage no users, and no clients whose service accounts, hold admin roles they lack.</li><li>Power held without an admin role counts the same: admins manage no organization admins and no subjects of fine-grained permissions whose power they lack, and hand out no roles or groups the policies of such permissions name.</li><li>Fine-grained permissions reach the single users and clients they name; delegated admins hand out, and act on users holding, only the roles they supervise; organization admins act on their organizations' members only.</li><li>Identity provider and federation mappers grant admin roles only where realm admins allowed it.</li><li>Only realm admins let clients reach the admin API, which hands such a client the roles of every administrator signing in to it: they bind the `admin-api` scope to clients, make it a default or allow it to registrations, change it or the mappers of the scope and of the built-in clients, and they alone change or delete a client the scope is bound to (redirect URIs, authentication, secret, mappers, scope mappings).</li></ul> | `authorization_matrix::every_operation_answers_by_the_roles_it_documents`; `escalation` tests (`admin_roles_are_handed_out_only_by_their_holders`, `groups_carrying_admin_roles_are_guarded`, `admins_manage_no_users_holding_admin_roles_they_lack`); `delegated_power` tests; `organization_admins::organization_admins_delete_no_members_administering_other_organizations`; `takeovers::admins_manage_no_clients_whose_service_accounts_outrank_them`; `resource_servers::evaluations_need_sight_of_the_user`; `sessions::sessions_of_superiors_are_not_ended_by_id`; `supervision` tests; `fine_grained` tests; `organization_admins::organization_admins_delete_no_members_who_outrank_them`; `organizations::links_making_managed_members_need_manage_users`; `organization_login::existing_accounts_join_through_the_provider_as_unmanaged_members`; `identity_providers::providers_refuse_mapped_admin_roles_unless_they_allow_them`; `user_federation::only_realm_admins_let_providers_grant_admin_roles`; `takeovers` tests (`only_realm_admins_let_clients_reach_the_admin_api`, `only_realm_admins_change_clients_that_reach_the_admin_api`, `only_realm_admins_change_the_admin_api_scope_and_hand_it_out`) |
| Organization admins mailing strangers from the realm's address | <ul><li>An invitation is sent again at most once per 30 seconds.</li><li>One address gets at most 5 invitation e-mails per hour from a realm, and an organization holds at most 200 pending invitations and invites at most 50 new addresses per hour (`mail_limits`); beyond that the admin API answers 429 with `Retry-After`.</li><li>The rates are counted in the single-use store all instances share; the pending count is read per request and can be exceeded by invitations two instances make at the same moment.</li></ul> | `invitations` tests (`an_invitation_is_resent_once_per_cooldown`, `an_address_gets_at_most_the_limit_of_invitation_mails_per_period`, `an_organization_holds_at_most_the_limit_of_pending_invitations`, `an_organization_invites_at_most_the_limit_of_new_addresses_per_period`) |
| Taking over accounts through settings | <ul><li>Only realm admins trust a provider's e-mail addresses (which links accounts by address), change the built-in clients admins sign in with, change supervision, change fine-grained admin permissions and their policies, or import into existing realms.</li><li>Only realm admins let a client carry roles of the `account` client (role scope mappings, bound client scopes that map them, hardcoded role mappers, composites, service account roles); full scope carries them neither into tokens nor to the account API.</li><li>Only realm admins change what the default role and the roles of `realm-management` contain.</li><li>Only realm admins add, change or remove realm keys, which verify the admin API's tokens.</li></ul> | `takeovers` tests (`only_realm_admins_trust_providers_e_mails`, `only_realm_admins_change_the_built_in_clients`); `supervision::only_realm_admins_change_supervision`; `permissions::only_realm_admins_change_admin_permissions_and_policies`; `escalation::only_realm_admins_change_what_protected_roles_contain`; `keys::only_realm_admins_add_change_or_remove_keys`; `escalation::imports_into_existing_realms_need_realm_admins` |
| Reading secrets | <ul><li>Secrets are write-only: answers and admin events leave them out.</li><li>Exports of a realm (documents and user pages, with or without secrets) are for realm admins only.</li><li>A stored secret is kept on an update only while it goes to the same place: an LDAP password while the servers stay, a provider's secret while its issuer and endpoints stay, an SMTP password while the server stays, a component's secrets while its module and declared hosts stay.</li></ul> | `email_settings` tests (`mail_settings_are_stored_without_answering_secrets`, `secrets_are_kept_only_for_the_same_destination`, `admin_events_never_carry_secrets`); `identity_providers::providers_keep_their_secret_unless_given_another`; `extensions` tests (`installations_keep_their_secret_settings_write_only`, `secret_settings_are_kept_only_for_the_same_destination`, `admin_events_never_hold_secret_settings`); `takeovers::only_realm_admins_export_secrets`; `transfers::only_realm_admins_export_the_realm`; `keys::keys_are_listed_with_their_public_parts_only` |
| Requests into the operator's network (SSRF) | <ul><li>The servers realms name are reached at public addresses and in `outbound.allowed_networks` only ([m4-server.md](migration/m4-server.md#outbound-destinations-m22)): names resolve to allowed addresses only and the connection goes to the address checked; addresses in URLs are checked before sending; no proxy, no redirects.</li><li>SMTP and LDAP connect to a checked address and verify certificates for the configured name.</li></ul> | `kc_net` tests; `backchannel::addresses_outside_the_allowed_networks_are_unreachable`; `smtp_tokens::token_urls_outside_the_allowed_networks_are_not_requested`; `smtp::servers_outside_the_allowed_networks_are_not_connected_to`; `directory::directories_outside_the_allowed_networks_are_not_connected_to` |
| Unexpected members | <ul><li>Request bodies and documents refuse unknown members, naming the field.</li></ul> | `realm::bodies_are_checked_strictly`; `identity_providers::unknown_members_of_provider_configs_are_refused`; `document_schema::the_schema_describes_closed_documents_with_every_member` |
| Exhausting the server | <ul><li>Documents up to `admin.document_max_bytes` (16 MiB), parsed off the async workers; other bodies up to 2 MiB.</li><li>Each listener holds at most `connections.max` connections, closes one that takes longer than `connections.header_timeout_secs` over a request's head or idles that long, and fails a body that pauses longer than `connections.body_timeout_secs` (`listener` tests).</li><li>YAML within the parser's budget (nodes, aliases, depth), so alias bombs are refused before they expand.</li><li>Realm documents imported through the admin API hold at most 500 users and 10 000 other entities, checked before anything is loaded or planned.</li><li>Listings and counts filtered by permission read a bounded number of candidates (1000 for a page once it holds a user, 10 000 for a page without one and for a count); a cursor of such a listing names only a user of its page, never a candidate the admin may not view.</li><li>Password hashing runs a bounded number of hashes at once and lets at most twice as many callers wait, each at most five seconds; the others get `503` at once, so waiting logins cannot hold every database connection.</li><li>Imports hash their passwords as bulk work, on at most half of the hashing permits, so they cannot starve logins, and one import through the admin API, of a realm or of a tenant, hashes at most 50 plain-text passwords, with no database transaction held while it reads the document and hashes.</li><li>The admin API exports a realm with its users only up to 500 users; larger realms are read page by page, each page loading only the names user documents need.</li><li>A pattern of a password policy or a user profile validation is at most 512 characters and 10 MiB compiled, and passwords over 1024 characters are refused before any rule reads them. Compiled patterns are kept per instance (at most 1024 patterns and 128 MiB), so a pattern is compiled once, not for each check.</li><li>Pages of at most 1000 (user queries 100); per-tenant quotas and request rates. Admin requests count once answered, against the tenant when the admin API authenticated their caller and against their address (an IPv6 caller's /64 network) when not, whatever the answer, so anonymous traffic cannot use up the admins' rate.</li></ul> | `extensions::transfer::documents_beyond_the_server_s_limit_are_refused`; `format::tests::alias_bombs_are_refused_before_they_expand`; `transfer::size::tests`; `password_work::tests::a_caller_beyond_the_line_is_refused_at_once`; `paging::tests::page_size_is_bounded`; `quotas` tests; `limits::unauthenticated_requests_do_not_use_up_the_admins_rate`, `anonymous_requests_use_up_no_admin_rate_whatever_their_answer`, `authenticated_requests_count_against_the_tenant_whatever_their_answer` |
| Lost updates | <ul><li>Resources and settings groups carry strong versions; a change with `If-Match` applies only to the version it names.</li></ul> | `versions` tests (`changes_apply_only_to_the_version_they_were_made_against`, `each_settings_group_has_its_own_version`) |
| Cross-site requests | <ul><li>The API reads bearer tokens only, never cookies, and grants cross-origin access only to the origins of the configured admin UI, without credentials.</li></ul> | `admin::the_admin_api_grants_no_cross_origin_access`; `admin_ui::the_admin_ui_signs_in_and_calls_the_admin_api_from_its_origin` |
| Tokens and secrets in clear text | <ul><li>A realm's `tls` setting refuses plain HTTP (403) before a token is read, on the native API and, with the `keycloak-compat` feature, on Keycloak's admin paths alike: the native calls made for a Keycloak-style request carry how it reached the server and its client's address, so they are refused, and recorded in admin events, as the caller's own.</li></ul> | `tls_requirement::plain_http_from_external_clients_is_refused`; `keycloak_compat::transport` tests (`compatible_routes_are_held_to_the_realms_tls_requirement`, `admin_events_of_compatible_calls_record_the_callers_address`) |
| Exhausting the server through compatible listings | <ul><li>With the `keycloak-compat` feature, a Keycloak-style listing answers 100 rows without `max` and at most 1000 whatever `max` asks for, reads them as one native page and holds nothing beyond the page; entries before `first` of a keyset listing are read and dropped page by page.</li></ul> | `kc-admin-compat` `window` and `native::reading` tests; `keycloak_compat::paging::compatible_listings_answer_a_bounded_page` |
| Steering a compatible route to another native route | <ul><li>With the `keycloak-compat` feature, every path parameter of a Keycloak-style route is written into the native request as one escaped segment (dot segments included), so it adds neither segments nor a query and the route calls only the native route it was written for.</li></ul> | `kc-admin-compat` `native::calls` tests (`a_part_of_the_path_stays_one_segment_whatever_it_holds`, `dot_segments_name_instead_of_walking`, `the_realm_is_one_segment_too`); `keycloak_compat::paths::a_path_parameter_cannot_reach_another_native_route` |
| Unrecorded changes | <ul><li>Every change records an admin event in its own transaction, in the realm and, for realm changes, in the tenant's admin realm.</li></ul> | `realm::changes_are_recorded_as_admin_events_when_the_realm_stores_them`; `realms::realm_changes_are_admin_events_of_the_tenants_admin_realm` |
| Impersonation used to reach more than the administrator may, or outlasting them | <ul><li>Off per client; the target's roles are all supervised by the administrator, or the administrator holds `realm-admin` from an admin realm.</li><li>The link is signed, works once within a minute and only while the administrator's session names its session.</li><li>The session ends no later than the administrator's, gets no offline access, passes no step-up, and leaves required actions, consent and device approvals to the user's own login.</li></ul> | `kc-admin-api`, `kc-login` and `kc-server` `impersonation_links` tests |

The analysis behind this entry found and fixed the following.

- **Taking over the accounts of superior clients.** `manage-clients` could rotate the secret of a
  client whose service account is a realm admin.
- **Trusted e-mails and built-in clients.** `manage-identity-providers` could make the realm
  trust a provider's e-mail addresses and sign in as any user; `manage-clients` could redirect
  `admin-cli`.
- **Secrets.** Exports with secrets needed no realm admin. Stored LDAP passwords, provider
  secrets and component secrets went to whatever new server an update named, including one the
  admin ran.
- **Clients reaching the admin API.** `manage-clients` could bind the `admin-api` scope to an
  application, or `manage-realm` add its audience to a scope the application had; every
  administrator signing in to the application then handed it their admin roles.
- **Organization admins** could delete members who outrank them.
- **Fine-grained permissions.** `manage-realm` could write an admin permission naming itself
  and so manage clients, users, groups and organizations it had no role for.
- **Policy evaluation.** An admin of one resource server could evaluate its policies for
  any user id and so read the roles, groups and organizations of users they may not view.
- **Managed members through provider links.** `manage-organizations` could link a provider
  with managed automatic membership, which made every account signing in through it a
  managed member, and then delete those accounts.
- **Exports.** Admins holding `manage-realm`, `manage-clients` and `manage-users` could
  export the realm and read areas their roles do not cover.
- **Sessions by id.** `manage-users` could end the sessions of superior admins by id,
  past the guard of the per-user route.
- **Composites of protected roles.** `manage-realm` and `manage-clients` could add roles to
  the realm's default role and to the roles of `realm-management`, or take them out.
- **Realm keys.** `manage-realm` could import a key it made and sign admin API tokens for
  any administrator or service account.
- **Power without admin roles.** `manage-users` could reset the password of an organization
  admin or of the subject of a fine-grained permission, or give themselves the role or group
  such a permission is for.
- **SSRF.** Every server a realm named was connected to wherever it pointed.
- **Provider configs** ignored unknown members.
- **Concurrent group moves closed a parent cycle:** two moves sent at once ("A under B" while
  B goes under a child of A) each passed the cycle check, and resolving the roles of the
  cycle's members then never ended (no tokens for them, and unbounded recursion on the
  instance). Moves of a realm now take turns and every walk up the tree visits a group once
  (m1-storage.md).
- **Anonymous traffic used up the admins' rate:** the admin request rate was counted per tenant
  before the token was checked, so unauthenticated requests could keep a tenant's admins out.
  The first fix told anonymous requests by their `401`; requests answered otherwise without a
  token (a method the path does not serve, a realm name that is none, a preflight of the admin
  UI) still counted against the tenant. The admin API now marks the requests whose caller it
  authenticated, and every other one counts against its address (#748).

### Open

- **Strong roles.** `manage-realm` changes flows, required actions and password and client
  policies, and `manage-clients` the redirect URIs and mappers of every client but the built-in
  ones: either shapes every login of the realm. They are as strong as Keycloak's, except that a
  mapper adds a role or names another client as audience only when its author could grant that
  role or manage that client. Only mappings of roles write
  into the claims tokens name roles in, and a role a mapper adds reaches tokens only within the
  client's role scope. Open: `hardcoded_role` mappers of clients with full scope and audience
  mappers, stored before the save-time check, are not re-checked when tokens are issued, a stored `role_rename`
  that imitates another role keeps working until it is saved again, and custom mappers write
  any claim.
- **Operators** with `manage-tenants` export any tenant with its secrets.
- **Quotas under concurrency.** Creations racing in other transactions may pass a quota by the
  few that race.
- **`If-Match` is optional.** A change without it applies to whatever version is current.
- **Audit.** Reads, failures and exports (with secrets too) leave no admin event. Refusals are
  security events in the log, not admin events. An admin acting in an impersonation session
  is recorded as the impersonated user; the `impersonate` login event names the admin.
- **Impersonation across tenants.** After an operator logs out, access tokens of a user they
  impersonated in another tenant last until they expire; codes and refresh tokens stop at once.
- **Outbound requests** go direct, without a proxy; SMTP tries only the first allowed address of
  its server.

## LDAP

User federation with LDAP directories and Active Directory: lookups and password checks at
login, imports, syncs, and writes back to writable directories (`kc-federation`,
`kc-federation-ldap`, the server's `FederationSyncJob`;
[m16-user-profile-ldap.md](migration/m16-user-profile-ldap.md)).

### What crosses

| From | Read by |
|---|---|
| Usernames, e-mail addresses and passwords typed at login | the filters and binds of `LdapDirectory` |
| Entries the directory answers: names, attributes, memberships, GUIDs | the mappers, the import, the sync |
| Provider and mapper settings from realm admins: URLs, bind name and password, filters, membership translation patterns | the adapter, the admin API's checks |
| Profile changes, passwords and grants of users of writable directories | writes back to the directory |

### Assets

- **The directory's users' accounts** in the realm, and the realm's trust in the directory's
  word: its passwords, e-mail addresses and grants.
- **The bind password,** often a privileged account of the directory.
- **The server's availability** to other realms and tenants.

### Threats

| Threat | Mitigation | Shown by |
|---|---|---|
| Filter injection | <ul><li>Every value in a filter is escaped (RFC 4515), GUIDs byte by byte; attribute names must parse as attribute names.</li></ul> | `filter::tests::values_cannot_change_the_filter`; `directory::searches_read_every_page_and_passwords_are_checked_by_binding` (`*` and `user1)(uid=*` find nobody); `federation::tests::active_directory_guids_are_read_and_searched_as_bytes` |
| DN injection | <ul><li>The relative name of a new entry is escaped (RFC 4514) and the result parsed again; control characters are refused.</li></ul> | `dn::tests::values_are_escaped_for_relative_names` |
| Signing in without a password | <ul><li>An empty password is refused before any bind (an unauthenticated bind succeeds on many servers); the bind name comes from the directory's search, never from what the user typed; several matching entries refuse the lookup.</li></ul> | `directory::searches_read_every_page_and_passwords_are_checked_by_binding`, `searches_keep_to_the_filter_and_refuse_ambiguous_names` |
| Password guessing through the directory | <ul><li>The realm's lockout is checked before any bind, and refusals count; an unreachable directory counts as no failure.</li></ul> | `federation::users_their_provider_disables_are_refused`, `users_of_unreachable_providers_are_kept_but_refused`; `active_directory_tells_why_it_refused_a_bind` |
| Eavesdropping, impostor servers | <ul><li>Certificates are verified against the given authorities or the web's roots; a refused StartTLS is an error, never a fall back to plain; StartTLS with `ldaps://` is refused.</li><li>Connections go only to public addresses and `outbound.allowed_networks`; referrals are not followed.</li></ul> | `directory::tls_connections_trust_the_given_certificates`, `directories_outside_the_allowed_networks_are_not_connected_to`, `searches_pass_over_references_to_other_servers`; `start_tls_needs_plain_urls` |
| Directory users taking over local accounts | <ul><li>An import creates a new user; a username or e-mail clashing with a local user is a conflict, not a link.</li></ul> | `users_clashing_with_local_ones_are_conflicts`; `users_found_at_a_provider_are_imported_once` |
| Verifying an address without proving it | <ul><li>With `trust_email`, the directory's addresses count as verified, except one the user set and the realm wrote to a writable directory, which stays as unverified as the user left it.</li></ul> | `addresses_users_write_to_trusted_providers_stay_unverified` |
| Admin roles from the directory | <ul><li>Mappers grant admin roles and groups carrying them only when the provider allows it, after names and patterns resolve; only realm admins allow it, change such a provider, add, change or delete its mappers, sync it, or delete it with its users.</li></ul> | `providers_grant_admin_roles_only_when_allowed`; `roles_and_groups_are_also_named_by_name_and_path`; `user_federation::only_realm_admins_let_providers_grant_admin_roles`; `user_federation_guards::only_realm_admins_delete_mappers_of_and_sync_providers_granting_admin_roles` |
| Lesser admins signing in as imported users | <ul><li>Only realm admins point a provider elsewhere: other URLs, transport, trusted certificates or vendor, or another way of finding user entries and reading their ids. The directory decides the passwords of the users imported from it.</li></ul> | `user_federation_guards::only_realm_admins_point_providers_elsewhere`; `kc_model` `federation::source` tests |
| Lesser admins deleting users who outrank them | <ul><li>Removing or unlinking a provider's imported users, and deleting a provider that has any, take a realm admin; each is an admin event, as a sync is.</li></ul> | `user_federation_guards::only_realm_admins_remove_or_unlink_imported_users`, `syncs_removals_and_unlinks_are_admin_events` |
| A same-named group elsewhere in the directory granting a mapped role | <ul><li>Membership rules over a user attribute count only the groups below the mapper's groups base, compared by their whole distinguished name; bare names count for nothing, and a mapper without a base names no group.</li></ul> | `below::tests`; `mapper::membership::tests::only_groups_below_the_base_grant_anything` |
| A realm password outliving the directory account | <ul><li>A user of an unsynced provider with a password in the realm is still asked about at the directory at every password login: disabled, locked or gone there, or the directory unreachable, the login is refused like a wrong password.</li></ul> | `unsynced_users_with_a_realm_password_still_answer_to_their_directory` |
| A directory account disabled or deleted while its user holds sessions | <ul><li>Grants that give tokens for a login or a session (code, refresh, offline) and single sign-on ask the directory again, at most once per `status_recheck_secs` per user, remembered in the shared store; a user it disabled, locked or no longer has loses every session and offline token. An unreachable directory keeps the last confirmation for `status_grace_secs`, then refuses.</li></ul> | `recheck::users_their_directory_withdrew_lose_their_sessions_at_a_recheck`; `grants::users_whose_account_no_longer_stands_get_no_tokens`; `federations::recheck` unit tests |
| Entries left in a writable directory by refused registrations | <ul><li>The realm's checks and insert run first; the directory is asked for the username before an entry is added, last; the entry is removed again when its creation fails half way or the request's transaction does not commit (compensations of login steps). A failed removal is logged with the entry's name.</li></ul> | `user_federation_creation::users_the_realm_refuses_get_no_entry_at_the_provider`; `federation::refused_creations_leave_no_entry`; `compensation::tests`; `writable_providers_take_new_users_and_lose_deleted_ones` |
| Users changing what they should not | <ul><li>The username is locked; users edit only the attributes mappers write back, and passwords reach writable directories only.</li></ul> | `read_only_providers_lock_what_they_set`; `writable_providers_take_profiles_and_passwords`; `directory_groups_take_the_memberships_the_realm_grants` |
| Reading or redirecting the bind password | <ul><li>Write-only, sealed at rest, redacted in `Debug`; kept on an update or a check only while the bind name, URLs, transport and trusted certificates stay.</li></ul> | `user_federation::providers_are_created_with_default_mappers_and_keep_their_password` |
| Directory details in answers to user managers | <ul><li>Failed writes to a directory on the user routes answer fixed texts; the provider's own, with server URLs, the bind name and entry names, is logged. Only checks and syncs, which take `manage-realm`, answer it.</li></ul> | `user_federation_errors::directory_failures_are_answered_without_the_directorys_words` |
| A directory stalling syncs | <ul><li>A tenant's syncs run one after another, so a tenant holds at most one of an instance's four places; the places are handed out in the order they were asked for.</li><li>A sync ends after its period, and after `jobs.federation_sync_max_run_secs` (30 minutes) at the latest, whatever period the realm admin set.</li><li>A sync is claimed only once it has a place: one waiting stays free for the other instances. A round waits for no sync and leaves out the tenants whose syncs still run.</li></ul> | `federation_sync::the_stalling_directories_of_one_tenant_hold_up_no_other_tenants_sync`, `a_stalling_directory_ends_and_the_tenants_next_sync_runs`, `providers_are_synced_once_per_period` |

The analysis behind this entry found and fixed the following.

- **Users of a writable, trusted directory could verify any address** by setting it in their
  profile: the realm wrote it to the directory and read it back as trusted.
- **Lesser admins could delete a provider that may grant admin roles,** and with it the admins
  it imported.
- **A stalling directory stopped every scheduled sync** of the instance that claimed it.
- **Four stalling directories of one realm held every sync place of an instance** for as long
  as the period their realm admin chose, and the syncs of other tenants claimed behind them
  ran out of time without running.
- **Lesser admins could delete a mapper of a provider that may grant admin roles and sync it,**
  taking the roles from every admin it imported.
- **Admins with `manage-realm` could delete or unlink every imported user,** admins who
  outrank them among them, and no admin event told.
- **Admins with `manage-realm` could point a provider at a directory of their own,** or at
  another UUID attribute of the same one, and sign in as any user imported from it, realm
  admins among them.

### Open

- **Plain transport** is the default; with it, bind and user passwords travel in clear text, and
  failover may move from an `ldaps://` URL to a plain one.
- **Hostile directories.** A realm admin may name a directory they run: its answers are read
  into memory without a cap on entries, a page's entries may trickle in until each message's
  timeout, and every password check opens a connection of its own.
- **Grant writes** reach every group of that name in the subtree.
- **Membership translation:** a mapper's source attribute may be one users can edit through a
  writable attribute mapper; patterns are limited only by `regex`'s own limits.
- **The UUID attribute** is not checked to be one the server assigns; duplicate external ids
  in a sync merge into one account.
- **The user filter** is raw text from realm admins; an unbalanced one can change the lookup.
- **Syncs:** a full sync deletes users imported by logins after it read the directory; a
  failure midway leaves earlier batches committed and skips removals.
- **First broker login** does not see directory users not yet imported, so an identity
  provider's account can create a clashing local user.
- **Checks** tell a refused connection from a timeout, which probes the allowed networks.
- **Untested:** hostname mismatch, a server refusing StartTLS, passwords containing NUL.

## Brokering

Signing users in through other identity providers: OpenID Connect, OAuth 2.0 and SAML 2.0
providers, first broker logins that create or link accounts, mappers, stored provider tokens,
and logouts the providers send (`kc-broker`, `kc-login`, `kc-saml`;
[m14-brokering.md](migration/m14-brokering.md), [m19-saml.md](migration/m19-saml.md)).

### What crosses

| From | Read by |
|---|---|
| The browser's return from the provider: `state`, `code`, `error`, a posted `SAMLResponse` | `kc_broker::login`, the connectors |
| The provider's answers: tokens, ID tokens, user info, SAML assertions, JWK Sets, discovery documents | the connectors, `kc_saml::ExpectedResponse::asserted` |
| Claims and attributes naming the user, their e-mail and what they may get | the mappers, first broker login |
| Logout tokens and SAML logout requests | the back-channel and SAML logout endpoints |

### Assets

- **Accounts linked to a provider,** and accounts a provider's claims could be linked to.
- **Admin roles,** which mappers could grant.
- **The tokens providers issue** for users, stored for clients that retrieve them.

### Threats

| Threat | Mitigation | Shown by |
|---|---|---|
| Login CSRF, a callback finished in another browser, replays | <ul><li>`state` names the pending login and carries a secret stored hashed, bound to the browser; it is taken once, within the login's lifetime.</li><li>The answer's `iss` (RFC 9207) must be the provider's, and must be there when the provider's metadata promises it.</li></ul> | `login::tests::the_state_names_the_session_and_is_given_up_once`, `other_secrets_providers_and_sessions_are_refused`; `broker_login::answers_from_other_browsers_or_refusals_do_not_sign_in`; `first_login::answers_that_do_not_verify_are_rejected` |
| Forged ID tokens | <ul><li>Signatures verify with the provider's keys only, each key with its own algorithm; `none` and symmetric algorithms are refused.</li><li>`iss` matches byte for byte, `aud` holds the realm's client (and `azp` names it among several), `exp` and `nbf` hold within the clock skew, `nonce` is the login's, `at_hash` matches when present; codes go with PKCE.</li></ul> | `signed::tests::symmetric_and_unsigned_tokens_are_refused`; `id_token::tests::every_expectation_is_checked`, `matching_tokens_pass`; `keys_verify_only_their_own_algorithm` |
| Spoofed subjects of OAuth 2.0 providers | <ul><li>The subject comes from the configured path of the user endpoint's answer only; an empty one is refused.</li></ul> | `oauth2::tests::identities_are_read_from_the_configured_paths`; `identity::tests::identities_need_a_subject` |
| Forged, wrapped or replayed SAML assertions | <ul><li>Every signature present verifies with the provider's certificates and covers the element read (no signature wrapping); comments are dropped and text joined.</li><li>`Destination`, `Recipient`, the audience and the times hold; the subject confirmation must name this login's request, so an assertion signed unasked or for another login signs in no one, whatever response wraps it.</li><li>Encrypted assertions use AES-GCM only, offer at most four encrypted keys, and are not decrypted for a response lacking a signature the provider always gives.</li></ul> | `encryption::too_many_encrypted_keys_are_refused`; `wrapping::wrapped_responses_assert_nobody`; `sign_on::signatures_are_those_the_provider_gives`, `responses_for_others_or_out_of_time_are_refused`, `assertions_naming_no_request_are_refused_whatever_wraps_them`, `encrypted_assertions_are_decrypted_with_the_realms_keys`; `saml_brokering::browsers_sign_in_through_a_saml_provider` |
| Taking over local accounts by linking | <ul><li>An account is linked without asking only when the provider's e-mails are trusted, the provider verified the address and so did the account; otherwise its owner proves it theirs (password or e-mailed link).</li><li>Disabled accounts and accounts linked to another identity of the provider are refused.</li><li>An account holding an address unverified is never handed to whoever proves the address: a trusted provider's verified address and an opened invitation take the address off such an account instead, and linking by e-mailed link is offered for verified addresses only.</li></ul> | `first_login::trusted_verified_emails_link_existing_accounts`, `untrusted_or_unverified_matches_ask_to_confirm_the_link`, `accounts_linked_to_another_identity_of_the_provider_are_refused`, `disabled_accounts_are_refused`; `existing_accounts_confirm_the_link_with_their_password`, `existing_accounts_confirm_the_link_by_email`; `first_login::a_proven_address_is_taken_off_the_account_that_claimed_it_unverified`, `broker_login::accounts_with_an_unverified_address_are_not_linked_by_email`, `invitations::the_invitee_registers_although_an_account_claimed_the_address_unverified` |
| Lesser admins making a provider sign in as others | <ul><li>Only realm admins trust a provider's e-mails, point an existing provider at another source (issuer, endpoints, claims naming the user, SAML entity, certificates), or create, change or delete a provider that may grant admin roles.</li></ul> | `takeovers` tests (`only_realm_admins_trust_providers_e_mails`, `only_realm_admins_point_providers_elsewhere`, `only_realm_admins_run_providers_that_grant_admin_roles`) |
| Admin roles from claims | <ul><li>Mappers grant admin roles, and groups carrying them, only when the provider allows it; syncing logins take away only what the provider granted.</li></ul> | `mappers::mappers_grant_admin_roles_only_when_the_provider_allows_it`, `groups_granting_admin_roles_are_joined_only_when_the_provider_allows_it`, `synchronizing_logins_take_away_only_what_the_provider_granted`; `identity_providers::providers_refuse_mapped_admin_roles_unless_they_allow_them` |
| Forged logouts | <ul><li>Logout tokens are verified like ID tokens, carry the logout event and no `nonce`, and end the sessions they name; SAML logout requests must be signed, are taken for five minutes after they were issued and once.</li><li>The `state` of a logout at a provider works once, in the single-use store all instances share, and only in the browser that started the logout (the hash of its binding secret is in the state); a replayed or foreign one gets the error page, no redirect and keeps its identity cookie.</li></ul> | `logout_token::tests::foreign_old_or_nonced_tokens_are_refused`, `tokens_without_the_logout_event_do_not_parse`; `brokering::providers_log_users_out_over_the_back_channel`; `saml_brokering::unsigned_logout_requests_of_providers_are_refused`, `providers_end_the_sessions_they_started`; `logout::logout_requests_are_usable_only_shortly_after_they_were_issued`; `broker_login::a_logout_state_works_once_and_only_in_the_browser_that_started_the_logout` |
| Leaking provider tokens | <ul><li>Stored tokens are sealed at rest and never exported; only confidential clients the token names, for providers they list, retrieve them.</li></ul> | `token_retrieval::retrieval_is_refused_unless_client_user_and_provider_qualify`; `stored_tokens::confidential_clients_retrieve_the_access_token_of_the_users_provider` |
| Requests into the operator's network | <ul><li>Providers are reached at public addresses and `outbound.allowed_networks` only ([Admin API](#admin-api)).</li></ul> | `kc_net` tests |
| Forged log lines | <ul><li>Users see a generic failure; the provider's own text is logged quoted, its control characters escaped: the plain log format itself quotes every value of more than one token, so the text cannot add fields to its line wherever it is logged.</li></ul> | `provider_errors_show_a_page`; `telemetry::plain` tests (`a_displayed_value_cannot_add_fields_to_its_line`, `a_value_cannot_close_its_own_quotes`) |

The analysis behind this entry found and fixed the following.

- **A provider admin could make a trusted provider answer from elsewhere.** Trust in e-mails
  survived a change of issuer, so `manage-identity-providers` could point it at a provider they
  ran and link to any account with a verified address, realm admins included.
- **`adminRoles: allowed` needed no realm admin** on identity providers.
- **SAML assertions naming no request were accepted** in an unsigned response naming the
  login's request.
- **Provider error texts were logged raw.**

### Open

- **SAML providers' service URLs** refuse the `javascript`, `data`, `vbscript` and `file`
  schemes when set through the admin API, as clients' URLs do; they are not limited to
  `http(s)`, and providers stored before that check or imported are not checked again.
- **Custom connectors and component mappers** may mark an e-mail verified whatever
  `trust_email` says.
- **Logout tokens** are not kept single-use; one replayed within its lifetime ends the user's
  newer sessions with the provider. With both `sid` and `sub`, `sub` is not compared.
- **Linking by e-mailed link:** the e-mail names the provider, not the identity at it, and
  opening it in another browser moves the login there after a confirmation that names the
  account and its address but not the identity to be linked; a user tricked into confirming
  links the attacker's identity to their own account.
- **`kc_action=idp-link`** sends the user to the provider without asking first.
- **Enumeration:** the confirm-link page names the colliding e-mail or username, which some
  providers let users choose; each such login can send the account's owner an e-mail.
- **Stored tokens** go to any confidential client the token names and that lists the
  provider, without the user's consent.
- **First broker login flows** are realm admins' to compose: a flow confirming a link with no
  step proving the account links without proof.

### Accepted

- **Password recovery by e-mail for unverified addresses.** The reset link goes to the address
  an account names, verified or not, and opening it verifies the address: ending that would
  lock out every self-registered user of a realm that does not require verified e-mails (the
  default). The reset changes only what the reset flow's own steps change on the account
  that holds the address; it links no identity and joins no organization. Whoever made the
  account keeps the other credentials, linked identities and sessions they put on it, so the
  owner of a mailbox who recovers an account they did not make shares it with its maker.
- **Unverified claims where an account cannot be without its address** (the e-mail is the
  username, the profile requires one, as the default profile does, or a user federation
  provider owns the account): the account keeps the address. An invitation to it is refused,
  and a provider's user with it is offered the colliding account, which is linked only by
  proving that account's password. Whoever registers an address first, unverified, keeps its
  owner from getting an account of their own with it until an administrator removes it.

## SAML

Realms as SAML 2.0 identity providers of SAML clients: authentication requests, the responses
and assertions the realm issues, single logout and metadata, and the XML and signature code
under them (`kc-saml`, `kc-xmlsec`, the server's `routes::saml`;
[m19-saml.md](migration/m19-saml.md)). The realm as a SAML client of other providers is in
[Brokering](#brokering).

### What crosses

| From | Read by |
|---|---|
| `AuthnRequest`s and `LogoutRequest`s over HTTP-Redirect (deflated, signed in the query) or HTTP-POST (enveloped signature), with `RelayState` | `kc_saml::binding`, `kc_xmlsec`, the request validation |
| `LogoutResponse`s from the clients' logout iframes | the SAML endpoint |
| Client settings: entity id, assertion consumer and logout URLs, certificates, name ID policy | the realm's answers |

Out of it go signed responses and assertions, optionally encrypted, to the clients' assertion
consumers, logout requests and responses, and the realm's metadata.

### Assets

- **Assertions,** which sign users in to the clients.
- **Users' identifiers** across clients, and their sessions.

### Threats

| Threat | Mitigation | Shown by |
|---|---|---|
| Assertions sent to an attacker | <ul><li>The assertion consumer must be one the client registered, compared as parsed URLs, and the response binding the one it is registered for; `Destination` must be the endpoint.</li><li>Unknown or disabled clients and refused requests get an error page; SAML errors go only to a registered consumer.</li></ul> | `authn_request::consumers_and_bindings_follow_the_provider`; `saml::requests_of_unknown_providers_are_refused`; `response::failed_requests_get_their_status_only` |
| Forged requests | <ul><li>Required signatures verify with the client's certificates: over the raw query (`SAMLRequest`, `RelayState`, `SigAlg`) or the enveloped signature; a signed request names its destination; RSA-SHA1 is refused.</li></ul> | `authn_request::required_signatures_are_checked_with_the_provider_certificates`; `binding::redirect_messages_inflate_and_verify_by_their_query`, `post_messages_verify_by_their_enveloped_signature`; `logout::logout_requests_are_checked_like_authentication_requests` |
| XML attacks | <ul><li>No document types, entities beyond the predefined ones, or processing instructions (no XXE, no entity bombs); at most 1 MiB, depth 64, 10,000 elements, 64 attributes, 32 namespace prefixes in scope; inflating stops at its limit.</li><li>Messages are decoded, inflated and parsed on the blocking pool, so a large one holds no async worker; a read that panicked is a server error.</li><li>Prefixes must be bound; comments are dropped and text joined.</li></ul> | `parse::document_types_entities_and_instructions_are_forbidden`, `limits_bound_documents`, `scopes_of_the_default_limits_stay_small`, `namespaces_must_be_declared_and_bound_correctly`; `binding::malformed_redirect_queries_are_refused`; fuzz targets `xml`, `saml_binding`, `saml_metadata` |
| Signature wrapping, weak algorithms, embedded keys | <ul><li>Exactly one enveloped signature, on the element read, whose id is unique; the transforms are enveloped-signature then exclusive canonicalization; SHA-2 and asymmetric methods only; `KeyInfo` is ignored, keys come from the client's certificates.</li></ul> | `signature::wrapped_signatures_do_not_vouch_for_other_elements`, `only_trusted_keys_verify_and_key_info_is_ignored`, `weak_or_unexpected_algorithms_and_transforms_are_refused`; `c14n::canonical_forms_parse_to_themselves`; `saml_interop::answers_signed_with_another_key_than_the_provider_s_are_refused` |
| Misdirected or replayed assertions | <ul><li>The audience is the client, `Recipient` and `Destination` the checked consumer, `InResponseTo` the request; assertions expire and are always signed; encryption is AES-GCM with RSA-OAEP for the client's certificate.</li></ul> | `response::successful_responses_carry_a_signed_assertion`, `encrypted_assertions_decrypt_for_the_provider_only`; `encryption::weak_or_mismatched_algorithms_are_refused`; `saml_interop::simplesamlphp_signs_users_in_through_the_realm` |
| Correlating users across clients | <ul><li>Persistent name IDs are pairwise (an HMAC per client); a forced format wins over the request.</li></ul> | `name_id::persistent_name_ids_are_pairwise_and_stable`; `authn_request::name_id_formats_follow_the_provider_policy` |
| Script injection through `RelayState` | <ul><li>The auto-posting form escapes every value.</li></ul> | `rendering::form_post_responses_carry_escaped_fields` |
| Logging users out from elsewhere | <ul><li>A logout request ends sessions only where the client has a part under the name it gives; session indexes count only in requests the client must sign, otherwise only the session of the browser carrying the request ends, and only after the user confirmed it, so a cross-site link logs nobody out.</li><li>The identity cookie is cleared only when the browser's own session ended; `LogoutResponse`s, which nothing checks, end nothing and leave it alone.</li></ul> | `saml::providers_log_their_users_out`, `unsigned_or_stray_logout_messages_leave_other_sessions_alone` |
| Unsolicited logins | <ul><li>Only clients that enable them, with a configured name; the response goes to their registered consumer.</li></ul> | `saml::providers_take_logins_they_did_not_ask_for_when_enabled`; `authn_request::unsolicited_logins_answer_the_provider_s_consumer` |

The analysis behind this entry found and fixed the following.

- **Unsigned logout requests ended other people's sessions.** With signing optional (the
  default), a request naming a session's index (its `sid`, which every OpenID Connect client
  sees) and the user's name at the client ended that session, without the user's browser.
- **Any `LogoutResponse` signed the browser out:** a link carrying an unchecked one, or a
  logout request naming someone else, cleared the identity cookie.

### Open

- **Unsigned requests are the default.** A request signed by a client that need not sign is
  not verified; its logout requests ask the user before ending the browser's session.
- **Replays:** for clients' logout requests `IssueInstant` is not checked and request ids are
  not kept, so a signed logout request without `NotOnOrAfter` stays usable (those of identity
  providers are taken once and only shortly after they were issued, see
  [Brokering](#brokering)).
- **Name IDs:** unless the format is forced, a request can ask for the username or the e-mail
  instead of the pairwise id; the e-mail format does not ask whether the address is verified.
  A `Subject` in an authentication request is only a hint; the assertion may name the user
  already signed in.
- **Bindings:** with `Requested`, an unsigned request can get its assertion over HTTP-Redirect,
  in the URL, at the consumer the client registered for that binding.
- **`RelayState`** has no length limit of its own, and unsolicited logins take the query's over
  the configured one.
- **Clients' URLs:** assertion consumer and logout URLs are not limited to `http(s)`, though
  script schemes are refused.
- **Assertion lifetime** defaults to the access token lifespan; metadata is unsigned.

## Secrets at rest

The secrets rows hold in PostgreSQL when key encryption keys are configured
([m3-crypto.md](migration/m3-crypto.md#secrets-at-rest-m22)): what the database, its backups
and its replicas keep, against those who read or write them past the server.

### What crosses

- Sealed values and wrapped data keys, written by the server and read back from a database
  that others may have read, copied, restored or changed.
- Calls to the key encryption key: a key file read at startup, or a key management service.

### Assets

- The secrets themselves: realm key material, client and provider secrets, LDAP bind
  passwords, SMTP passwords, OTP seeds, stored brokered tokens, queued e-mails, the secret
  notes of logins.
- The meaning of each secret: that a client's secret is that client's, a realm's signing key
  that realm's.

### Threats

| Threat | What stops it | What shows it |
|--------|---------------|---------------|
| Reading secrets from the database, a backup or a replica | <ul><li>AES-256-GCM-SIV under per-tenant data keys stored only wrapped by a key encryption key outside the database.</li></ul> | `sealing::secrets_are_sealed_in_every_row_and_open_again`; `sealing::changed_or_unkeyed_secrets_do_not_open` |
| Moving a sealed value to where its secret is used differently or sent elsewhere | <ul><li>A value is sealed for its tenant, data key, table, column and row, and opens nowhere else.</li></ul> | `sealing::tenants_cannot_open_each_others_secrets`; `sealing::a_sealed_secret_copied_to_another_row_of_its_column_does_not_open`; `tenant::tests::a_sealed_secret_opens_only_in_the_column_and_row_it_was_sealed_for` |
| Replacing a sealed secret by a known plain one | <ul><li>With keys configured, a stored secret that is not sealed is refused; `storage.encryption.accept_unsealed` is off by default and warns on every such read.</li><li>Rekeying reads under the same setting, so it seals no planted value.</li></ul> | `sealing::secrets_stored_in_the_open_are_refused_unless_accepted_and_then_sealed_once_written`; `rekeying::rekeying_seals_secrets_stored_in_the_open` |
| Changing a sealed value | <ul><li>Authenticated encryption: a changed value fails to open as an encryption error.</li></ul> | `sealing::changed_or_unkeyed_secrets_do_not_open` |
| A data key of a deleted or restored tenant | <ul><li>Every tenant transaction checks that the data key it holds is the tenant's newest stored one.</li></ul> | `sealing::tenants` tests |

### Open

- **Rolling a row back.** An older sealed value of the same row and column, taken from a
  backup, opens: nothing binds a value to a version of its row.
- **Deleting or swapping whole rows,** and everything that is not a secret (roles, redirect
  URIs, flags), is not protected by sealing: a writer of the database remains an administrator
  of everything in it.
- **Without key encryption keys** nothing is sealed; the server warns at startup.
- **While `accept_unsealed` is on,** planted plain values are read.
- **Values written for no column** (JSON serialized through the generic helpers) are bound to
  tenant and data key only; no secret column uses that path.
