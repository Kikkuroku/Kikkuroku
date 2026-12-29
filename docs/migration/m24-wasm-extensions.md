---
title: "M24 - Extensions as WebAssembly components (design)"
sidebar:
  label: "M24 - Extensions as WebAssembly components"
  order: 24
---

Keycloak is extended with Java providers that run inside its JVM. Kikkuroku has compiled-in
Rust extensions (m4-server.md), which need a binary of their own. This stage adds a second kind:
WebAssembly components that the operator installs for the whole installation and that tenants
install for themselves, at runtime, without a restart. Both kinds implement the same traits, so
the core does not tell them apart. Decision 16 of the roadmap.

Status: protocol mappers, identity provider mappers, profile validators and event sinks as
components of the operator work (crate `kc-wasm`, server feature `wasm`); the other worlds and
tenants' components are design.

## Keycloak

| Keycloak | Kikkuroku |
|----------|-------------|
| Providers: `ProviderFactory` classes of an SPI in JARs under `providers/`, found through `META-INF/services` at `kc.sh build`, running in the server's JVM with its full rights | compiled-in `Extension`s (unchanged), and components: `.wasm` files implementing worlds of the WIT package `kikkuroku:extension`, run by wasmtime in a sandbox |
| Installed by the operator only; adding or updating one needs a build and a restart of every node | the operator installs components from `components.directory`, read at startup; tenants install their own through the admin API, active on every instance without a restart |
| No isolation: a provider reads every realm, the file system, the network and the process environment | a component sees what its call passes in and what its world imports: no file system, no environment, no sockets; outbound HTTP only through the host, within limits |
| Server-wide settings: `spi-<spi>--<provider>--<property>` options (CLI, `keycloak.conf`, `KC_SPI_…` variables), read in `ProviderFactory.init(Config.Scope)` | installation settings: for the operator's components `[extensions.<name>]` and `KC_EXTENSIONS__<NAME>__<KEY>`, as for compiled-in extensions, with `env:` and `file:` references; for tenants' components a document stored with the installation, secrets sealed |
| Settings per use: string maps of `ComponentModel`, `AuthenticatorConfigModel`, `ProtocolMapperModel`, described by `getConfigProperties()` (`ProviderConfigProperty`, `PASSWORD` for secrets, vault references `${vault.key}`) | settings per use: the string maps that mappers, validators and steps already carry, checked against the schema the component declares |
| Scripts: JavaScript authenticators, policies, mappers and SAML mappers in JARs with `META-INF/keycloak-scripts.json`, run by a JS engine in the JVM (feature `scripts`) | not ported; components replace them, in any language that compiles to a component (Rust, JavaScript, Python, Go, C#) |

## Extension points

A world per extension point. Each implements an existing trait through an adapter, so built-in,
compiled-in and component providers share one registry per point.

| Keycloak SPI | Trait | World | Phase | Tenants |
|--------------|-------|-------|-------|---------|
| `ProtocolMapper` | `CustomMapper` | `protocol-mapper` | 1 | yes |
| `IdentityProviderMapper` | `CustomIdpMapper` | `idp-mapper` | 1 | yes |
| user profile `Validator` | `AsyncValidator` | `profile-validator` | 1 | yes |
| `EventListenerProvider` | `EventSink`, `EventListener` | `event-sink` | 2 | yes |
| `RealmResourceProvider` | `RouteHandler` | `route` under `…/realms/{realm}/ext/{name}/` | 2 | yes |
| `Authenticator` | `StepComponent` (flow steps through `ComponentAuthenticator`), `RealmSteps` | `authenticator` | 3 | yes |
| `RequiredActionProvider` | `ActionComponent` (required actions through `ComponentRequiredAction`), `RealmActions` | `required-action` | 3 | yes |
| `UserStorageProvider` | `UserFederation` | `user-federation` | 3 | yes |
| client policy conditions and executors, authorization policies | (M17, M20) | later | later | yes |
| `PasswordHashProvider` | `HashVerifier` | none | - | - |
| admin permissions | `AdminAuthorizer` | none | - | - |

Password hashing stays compiled-in: it is the most CPU-heavy path and runs before a user is
known. Admin authorization stays compiled-in: it decides across tenants.

A component call is asynchronous: it yields to tokio while it runs (see Isolation and limits).
`CustomMapper::map` is therefore `async` and returns `Result<MappedToken, MapperError>`; the
issuer awaits it, and a failing mapper fails the token request with `server_error`
("a protocol mapper failed"), logging the mapper and the cause. Built-in mappers are unchanged.
The user profile's rules stay a pure, synchronous engine (imports plan with it too), so
validators that are awaited get a check of their own before the rules run:

- `AsyncValidator::check(realm, config, value)` beside the synchronous `CustomValidator`;
  `Extensions::with_awaited_validator` and `ValidatorRegistry::with_awaited` register one.
- `UserProfile::checked(target, changes)` asks the awaited validators about every value the
  rules could look at: the submitted values (normalized as the rules normalize them), the
  current values of an existing user and the default values of each attribute one of them
  validates. Their verdicts go into a copy of the registry; `validate_checked` validates with
  it. Without awaited validators nothing is asked and nothing copied.
- The `custom` rule of an awaited validator reads the verdict. A value without one is refused
  (`UnknownValidator`), so a path that did not fetch verdicts never lets a value through
  unchecked. A profile without its realm (`UserProfile::new`) asks no awaited validator.
- Every path that validates a profile fetches them: the admin API creating and updating users
  (`UserRepresentation::checked` before `apply`), imports (for every user of the document,
  before planning), the account API, registration, the update profile and verify profile
  required actions (the latter for the stored values at each login), update e-mail, and the
  profile review of first broker logins. Each has a test with an awaited validator.

## Components and their worlds

The WIT package `kikkuroku:extension@0.1.0` lives in `wit/` and is versioned with semver. Every
world exports `plugin.describe`, which answers once, at installation:

- name and version, one line of at most 128 characters each;
- the extension points it implements (`points`: `protocol-mapper`, `idp-mapper`,
  `profile-validator`, `event-sink`, `route`, `authenticator`, `required-action`);
- the JSON Schema of its installation settings, with secret fields marked `"writeOnly": true`,
  and of its settings per use, which hold no secret: they are stored and answered as they are,
  so a component marking one `writeOnly` is refused. A schema is at most 64 KiB. References outside it (`$ref`,
  `$schema`) are not resolved. It holds at most 32 regular expressions (`pattern`,
  `patternProperties`), which use the linear-time `regex` engine: no lookaround or
  backreferences, 64 KiB each compiled;
- the hosts it calls over HTTP, at most 64. `{url}` stands for the host of the URL in the
  installation setting `url`, so whoever installs a component chooses where it sends, as with a
  Grafana data source, and a published component is configured, not rebuilt. Such a setting
  must be a property of the installation schema that is not secret (its host would show in
  descriptions and errors). Set, it must hold a URL with a host, or the installation is refused;
  not set, it grants nothing.

Calls pass what the trait passes: the tenant, realm and request id, the installation settings,
the settings of this use, and the subject (a mapper's token and user, a validator's value, an
event). Tokens and events cross as JSON, so the WIT stays stable while the model grows; the rest
are WIT records. Failures are a WIT variant: `invalid` (the input is wrong), `unavailable` (try
again later, e.g. a receiver is down) and `refused`.

Imports: `kikkuroku:extension/log` (into `tracing` with tenant and component, at most 32 lines
per call, each cut at 1,024 characters with control characters escaped) and WASI 0.2, which compilers for `wasm32-wasip2` link into every component. WASI is
linked with a context that has no preopened directories, no environment variables or arguments,
stdin closed, stdout discarded and stderr kept per call (4 KiB, shown with a trap, e.g. a
panic's message); every socket address is refused and name lookups are off. A component
importing anything the server does not link is refused when it is loaded.

HTTP goes through the host's own interface, `kikkuroku:extension/http.send` (a method, URL,
headers and body; the status, headers and body of the answer), not `wasi:http`. The host sends
it with its own client, whose resolver hands out checked addresses only, so the connection goes
to the address that was checked; `wasi:http`'s streams would need a connector of the host's own
to pin it. Libraries built on `wasi:http` therefore do not work in components for now. Only
calls of extension points that do I/O may send (event sinks, routes, authenticators and
required actions; later federation): a protocol mapper or validator that imports `http` is refused with every request.

A component may implement several extension points: one file can be a protocol mapper and an
identity provider mapper of the same name. The server asks every component through the world
`plugin-component` (`plugin.describe` alone) which points it implements, and refuses it unless it
exports exactly the interfaces of those points: a declared point it does not export (or exports
with another shape, e.g. built against an older package), an exported one it does not declare,
or none at all. The error names each mismatch; the points show in the log when the component
loads.

The world `protocol-mapper-component` exports `protocol-mapper.map-claims`: it gets the
call context (tenant and realm ids), the installation settings, the mapper's settings, the
subject and the token so far (claims and audiences) and answers the token that replaces it. The
subject is a JSON object: `user` (`id`, `username`, `email`, `emailVerified`, `firstName`,
`lastName`, `attributes`), `clientId`, `roles` (`name`, `client` for client roles), `groups`
(paths), `organizations` (aliases), `session` (`id`, `notes`) and `acr`.

The world `idp-mapper-component` exports `idp-mapper.map-identity`: it gets the call context,
the settings, the provider's identity (`provider`, `subject`, `username`, `email`,
`emailVerified`, `firstName`, `lastName`, `claims`) and the account as the mappers before it
shaped it (username, e-mail and whether it is verified, first and last name, attributes), and
answers the account that replaces it. Roles and groups are left out: the account carries them
as internal ids that components do not know, and a component naming any role could hand out
admin roles past the checks that keep built-in mappers from granting them (m14-brokering.md).
Built-in mappers (`claim_to_role`, `hardcoded_role`, `hardcoded_group`, membership translation)
map them. `CustomIdpMapper::map` receives the realm of the mapper for the call context. A
failure fails the login: `unavailable` and timeouts as `Unavailable`, everything else, an
e-mail that is no address included, as `Misconfigured`.

The world `profile-validator-component` exports `profile-validator.check-value`: it gets the call
context, the settings, the validation's settings and one non-blank value, and answers `none`
when the value passes or a violation (a message key the realm's texts translate, and its
arguments) when it does not. A component that fails, traps or times out refuses the value as
`error-invalid-value`, logging why.

The world `event-sink-component` exports `event-sink.deliver` and imports `http`: it gets the
call context, the installation settings and the event as webhooks receive it (`version`,
`tenantId`, `realmId`, `type`, `event`). The component is an `EventSink` named like it, which
realms name like the `webhook` sink; deliveries go through the event outbox, at least once each
with the same event id, after the transaction that recorded the event committed. `unavailable`
answers, timeouts and host errors are retried with the outbox's backoff; every other failure,
a trap included, gives the event up.

The worlds `authenticator-component` and `required-action-component` export `authenticator`
and `required-action` and import `http`; they are described under Authenticators and Required
actions below. Both describe pages with the types of the interface `pages`, which holds no
functions.

Components hold no state between calls: every call gets a fresh instance. What a component has
to remember lives in its own service, called over HTTP. So every instance of the server answers
the same, whichever one a request reaches.

## Authenticators

Steps of login flows (Keycloak's `Authenticator`) as components, for the logins the built-in
steps do not cover: a second factor through a vendor's API, a push approval, a risk check, a code
sent through a channel of the tenant's. The world `authenticator-component` exports
`authenticator` (`requires-user`, `authenticate`, `action`) and imports `log` and `http`.

| Keycloak | Kikkuroku |
|---|---|
| `Authenticator.authenticate(AuthenticationFlowContext)`, `action(...)` | `authenticate(step)` and `action(step, form)`, each answering a decision |
| `context.challenge(form.createForm("my.ftl"))` with a FreeMarker template in the theme | a page described as data, shown by the theme's generic `component` template |
| `context.success()`, `failure(...)`, `attempted()`, `setUser(...)`, `forceChallenge(...)` | `success`, `denied`, `attempted`, `identified(username)`, `challenge(page, state)`, `failed(page, state)` |
| auth notes (`setAuthNote`), any number, any size | `state`: a string map the server keeps for the step, at most 32 entries of 1,024 characters |
| `requiresUser()`, `configuredFor(...)`, `setRequiredActions(...)` | `requires-user`, asked once when the component loads; the rest is the component's own decision (`attempted`) |
| `AuthenticatorFactory.getConfigProperties()` | the usage schema, checked when a flow naming the step is written |
| the user model with credentials and the session | the user as JSON (`id`, `username`, `email`, `emailVerified`, `firstName`, `lastName`, `attributes`), the client id, the locales, the step's settings and state; never credentials |

- **Pages.** Tenants never place markup on the shared origin (M7, decision 6), so a component
  brings no template. It describes a page: a title, an optional message (an error or not),
  typed fields (`text`, `password`, `code`, `email`, `number`, `checkbox`, `select` with its
  options), each with a name of 1 to 64 ASCII letters, digits, `_`, `-` or `.`, and the text of
  the submit button; at most 16 fields, 64 options to a select and 1,024 characters to a text.
  The theme's `component` template shows it with the realm's look, every text escaped, with the
  page's form token like every flow page; `code` fields ask for digits the browser may fill in
  (`inputmode="numeric"`, `autocomplete="one-time-code"`). Texts are the component's own, in the
  locale the call names first: the user's `locale` attribute, the client's `ui_locales`, then
  the realm's default.
- **Answers.** `action` gets the submitted fields without the form token, which the server
  checks and drops before any step sees the form.
- **State.** What a challenge returns as `state` is kept as one note of the authentication
  session per step (`component-state.<step>`), JSON, until the next answer, and handed back with
  it. The limits keep a component from growing sessions; a larger state fails the login. The
  state travels with the authentication session, which every instance reads, so the answer may
  reach any instance; the component itself keeps nothing between calls.
- **Decisions.** `success` passes the step; after an answer it also counts as a successful
  second factor of the identified user, clearing their failures. `failed` shows the page again
  and counts a failed second factor of the user for brute-force detection, so a step guessing
  codes locks like OTP does. `identified(username)` makes the flow's user the account of that
  username, as the username form does. `attempted` skips the step, `denied` ends the login with
  `access_denied`.
- **Failures.** A component that answers a failure, traps, times out or describes a page or
  state beyond the limits fails the login with a server error (`AuthErrorKind::Component`),
  logged with the component; it never lets the user through.
- **Calls** run like every component's: CPU and wall time, memory, slots and the tenant's share;
  `http` to the declared hosts within the HTTP limits.
- **Where they come from.** The operator's components (`components.directory`, installation by
  reference) that export `authenticator` are registered as flow steps under their name at
  startup, beside the built-in ones; flows name them like any step, and `providers` of
  `GET /v1/server-info` lists them. A realm's installations are steps of that realm's flows
  under the installation's name: before a flow runs, the engine looks up the steps its registry
  lacks among the realm's enabled installations that implement `authenticator` (`RealmSteps`),
  through the request's transaction, as realms' mappers are found; the server's own steps are
  never looked up, and installations cannot take their names. A step naming no such
  installation (removed, disabled, or not implementing `authenticator`) fails the login with a
  server error.
- **Writing flows.** The admin API checks a flow against the server's steps and the realm's
  installations together: a step naming an installation must implement `authenticator`, sit
  where steps sit (not as a sub-flow's `form`), and have settings its usage schema takes; a
  refusal names `steps[i].config` with the schema's reason (`ConfigErrorKind::Refused`, paths
  only, never values). Steps of names neither offers are refused as unknown providers, unless
  disabled.

## Required actions

Keycloak's `RequiredActionProvider` as components: the world `required-action-component`
exports `required-action` and imports `log` and `http`.

| Keycloak | Kikkuroku |
|---|---|
| `evaluateTriggers(context)` adding the action to the user | `triggered(action)`, asked for each enabled action of the realm at every login: due though neither the user nor the login lists it |
| `requiredActionChallenge(context)`, `processAction(context)` | `ask(action)` and `process(action, form)`, each answering a decision |
| `context.success()`, `ignore()`, `failure()`, `challenge(...)` | `completed`, `skipped` (stays pending), `refused` (the login cannot complete), `challenge(page, state)` |
| `RequiredActionFactory.isSupported`/`initiatedActionSupport()` | `initiated-by-applications`, asked once when the component loads; `kc_action=alias:parameter` hands the parameter in |
| `getConfigMetadata()`, `RequiredActionConfigModel` | the usage schema, checked when the action is registered and when its settings change |
| the user model, writable | the user as JSON, never credentials; components do not change the user |

- **Pages and state** work as for authenticators: the same page types (interface `pages`),
  the same limits, and the state kept as one note of the authentication session per action
  (`component-action-state.<alias>`) until the answer.
- **Users stay as they are.** An action component completes or not; what it records lives in
  its own service, as `consent_record` (`sdk/rust/examples`) keeps consents to the terms'
  versions in a consent service: it is due while the service holds an older consent and
  records the new one once the user accepts. Profile changes stay with the built-in actions.
- **Where they come from.** The operator's components exporting `required-action` are
  required action providers under their name, as compiled-in extensions' are. A realm's
  installations are providers of that realm's actions under the installation's name, looked
  up before the realm's actions run (`RealmActions`), only for providers the server lacks;
  installations cannot take the names of the server's actions.
- **Registering.** A realm runs the actions it has registered: the admin API registers one of
  a provider the server offers or of one of the realm's installations
  (`POST /authentication/required-actions`), checks its settings against the usage schema,
  and removes registered ones that are not built in (m8-admin-api.md).
- **Failures** of a component (an answer it refuses to give, a trap, a timeout, a page or
  state beyond the limits) fail the login with a server error, never completing the action.

The example `push_approval` (`sdk/rust/examples`) asks an approval service at its `url` to send
the user a request, waits on a page with no fields, and passes the step once the service answers
`approved`.

## Configuration

Two levels, as in Keycloak:

1. **Installation settings**, once per installed component.
   - The operator's components read them like compiled-in extensions: `[extensions.<name>]` in
     the file, `KC_EXTENSIONS__<NAME>__<KEY>` in the environment, so every deployment way
     (TOML, Helm `config`, systemd credentials, Kubernetes secrets as variables) works
     unchanged. Secret fields (top-level properties marked `"writeOnly": true`) take
     `env:VARIABLE` and `file:/path` references, resolved by the host when the configuration
     loads, like the server's own secrets. A section that does not match the component's
     schema stops the server, as for compiled-in extensions; errors name the failing setting,
     never its value. Without a section the settings are `{}`. `KC_…` variables are read in
     lower case and cannot spell `-`, so sections match extension names ignoring case with `_`
     for `-` (`KC_EXTENSIONS__TEST_MAPPER__…` configures `test-mapper.wasm`), and keys are
     matched to the schema's property names ignoring case, `_` and `-`:
     `KC_EXTENSIONS__MAPPER__API_KEY` sets `apiKey`.
   - Tenants' components get them through the admin API, stored with the installation (see
     [Admin API](#admin-api)). Secret fields are sealed with the store's data keys
     (m3-crypto.md) and never answered back. References are not resolved: a tenant must not
     read the server's environment or files.
2. **Settings per use**: the string maps a protocol mapper, IdP mapper or validator already
   carries. Each call checks them against the component's schema; for tenants' components
   the admin API also checks them when they are written (see [Admin API](#admin-api)).

A component never sees the process environment: its WASI environment is empty. What it may know
of the server (public URL, tenant, realm) comes with each call.

## Isolation and limits

One wasmtime `Engine` per server, with the pooling allocator and epoch interruption. A thread
advances the epoch every millisecond while the engine lives. A call's CPU budget counts the
ticks that pass while it runs: at each one it yields to tokio, and once the budget is spent it
traps. Its wall time (waiting for a slot included) is a timeout around the whole call. Slots
are the pool's size: calls beyond them wait, the operator's components for their wall time,
realms' for `components.realms.queue_millis` (250 ms) at most. A call that found no slot in
that time fails as unavailable (`503` from a route, a retry for an event sink, a server error
for a login or token request). The wait is short because logins and token requests wait with
their database transaction open: a realm whose components hold every slot (waiting on HTTP or
on a clock costs no CPU budget) would otherwise keep one pooled connection per queued request
for the whole wall time and empty the pool for every tenant. The line is bounded too: at most
`components.realms.waiting` (16) calls wait on an instance, of a tenant with a share at most as
many as its share, and a call beyond them fails at once. So calls of realms' components hold at
most `concurrency` + `waiting` connections (24 of the pool's 40), however many requests reach a
hostile realm; the server warns at startup when the pool is not larger than that. Protocol
mappers, IdP mappers and validators have no HTTP to wait for, so they end after
`components.realms.mapping_wall_millis` (500 ms) once they hold a slot. Event sinks and routes
run with no transaction open. Flow steps and required actions still run within the login's
transaction, for up to the wall time; the bound above is what keeps them from emptying the pool.
A tenant's share is read through the store before a call; with the cache off (or the tenant not
in it) that read takes a second connection while the request holds its own, which the bound does
not count: keep the cache on where realms install components.
Keycloak has no counterpart.

The engine also runs components compiled to Wasm GC, as scala-wasm compiles Scala: the GC,
typed function references and exception handling proposals are on, with wasmtime's copying
collector. Each slot has one garbage-collected heap (`total_gc_heaps` is the concurrency), which
the pooling allocator sizes like linear memory, so `memory_mib` bounds it too. `memory_mib` is
what one call holds in all: a component may have up to four linear memories besides the heap,
and the call's store counts every growth of any of them against the one limit (wasmtime's own
`StoreLimits` bounds each memory separately, which would allow four times the limit). Tables
stay outside it, bounded by the pool (16 per component, 20,000 elements each), and a call
holds at most 1,024 host resources (WASI streams and pollables) at once. The copying
collector keeps two halves, so live objects get about half of it; a call keeping more alive traps
with "GC heap out of memory", and the next call runs (tested with
`sdk/scala/fixtures/gc-hog`). Keycloak has no counterpart.

| Limit | Tenants (default) | Operator (default) |
|-------|-------------------|--------------------|
| CPU per call: mappers and validators | 10 ms | 50 ms |
| CPU per call: IdP mappers, event sinks, routes | 100 ms | 1 s |
| Wall time per call, including outbound HTTP | 5 s | 30 s |
| Wall time of a mapper or validator once it holds its slot | 500 ms (`components.realms.mapping_wall_millis`) | the wall time |
| Calls waiting for a slot at once, per instance | 16 (`components.realms.waiting`) | unlimited |
| Wait for a free slot, within the wall time | 250 ms (`components.realms.queue_millis`) | the wall time |
| Memory per call, all its memories and its garbage-collected heap together | 16 MiB | 64 MiB |
| Size of a component | 8 MiB | 64 MiB |
| Concurrent calls | 8 per instance | 16 per instance |
| Components per tenant | unlimited (`limits.extensions`) | - |
| A tenant's calls at once, per instance | unlimited (`limits.extension_concurrency`): any free slot | - |
| A tenant's CPU per call, memory per instance | the above (`limits.extension_cpu_millis`, `limits.extension_memory_mib`) | - |
| Module bytes stored per tenant | unlimited (`limits.extension_module_bytes`) | - |
| Outbound requests per call, answer size, time per request | 4, 1 MiB, 5 s | 8, 1 MiB, 10 s |

The operator's are the defaults of `components.cpu_millis` (for every world for now),
`components.wall_millis`, `components.memory_mib`, `components.concurrency`,
`components.http_requests`, `components.http_max_bytes` and `components.http_timeout_secs`;
`components.request_max_bytes` (1 MiB) bounds the bodies routes are given, for both. Calls hold
at
most concurrency × memory (1 GiB by default), which pods are sized for. The tenants' are the
defaults of `components.realms.module_max_bytes`, `components.realms.cpu_millis` (for every
world for now), `components.realms.wall_millis`, `components.realms.memory_mib` and
`components.realms.concurrency`, which bounds compilations of modules too (one tenant's to
half of it, see Storage, instances and HA); their
outbound requests take the operator's limits. The number of components and the bytes of their
stored modules are tenant quotas (m21-ha.md): like the other quotas they are unlimited unless the
server's `limits` or the tenant's own set them, for instance `limits.extensions = 20` and
`limits.extension_module_bytes = 167772160` (20 modules of the 8 MiB `module_max_bytes`).
Installing a component past `extensions`, or uploading a module the realm does not store yet past
`extension_module_bytes`, answers `409` with `error-quota-reached`; a re-upload of a stored module
takes no more bytes, and unused modules deleted by the upload no longer count. Every stored
module counts, installed or waiting for its installation.

A tenant's share of the realms' runtime is a tenant limit too, set like the quotas (the server's
`limits`, a tenant's own `limits` through the tenants API: `extensionConcurrency`,
`extensionCpuMillis`, `extensionMemoryMib`, positive or `"unlimited"`), so that one tenant's
components cannot take every slot:

- `extension_concurrency` is how many of the tenant's calls run at once on each instance: a call
  holds one of the tenant's slots besides one of the runtime's, and waits for both within the
  queue time. Waiting for the tenant's own slots does not count as the runtime being busy
  (`CallObserver::waited`, the health report's `components` check): other tenants are not held
  up.
- `extension_cpu_millis` and `extension_memory_mib` lower the CPU budget of each call and the
  memory of each instance below `components.realms.cpu_millis` and `memory_mib`; they never raise
  them, since the instance pool is sized by the runtime's. A component that needs more memory to
  start than its tenant's share fails like any trap.
- Limits are read from the tenant at each lookup of a component (the store's tenant cache, which
  every instance drops when the tenant changes), so a changed limit applies to the next call on
  every instance. Slots are kept per instance, tenant and limit, so a changed concurrency takes a
  new set of slots while calls holding the old ones finish. `kc-server import` runs components
  with the server's default limits.

- A call that runs past its CPU budget traps; one that waits past its wall time is cancelled,
  and one that found no slot within the queue time never starts.
  Both become the trait's error, never a panic. Mappers and validators fail closed: the token
  request or the profile update fails with a server error naming the component in the log. An
  event sink's failure is `Retryable`, so the outbox delivers again.
- Calls run in wasmtime's async mode and yield to tokio at every epoch tick, so a busy component
  never holds a worker thread.
- Outbound HTTP goes through the host's client: `https` only (`components.allow_http` allows
  `http` for development), the hosts the component declared in `plugin.describe` (`hosts`: names,
  addresses, `*.example.com` for subdomains, or `{setting}` for the host its installation sets),
  no redirects, no proxy, the size and time limits
  above, at most 64 headers. Names resolve to public addresses only: loopback, private,
  link-local (the cloud metadata address among them), shared, reserved, documentation,
  multicast and unspecified addresses are refused, IPv4 addresses mapped into IPv6 too, and a
  URL naming such an address directly is refused before anything is sent. IPv6 addresses must
  be global unicast (`2000::/3`) outside protocol assignments (Teredo included) and
  documentation; NAT64 (`64:ff9b::/96`) and 6to4 (`2002::/16`) addresses count by the IPv4
  address they embed, since DNS64 maps any name into NAT64's prefix (`kc_net::public`, which
  also confines the servers realms name, [m4-server.md](m4-server.md#outbound-destinations-m22)).
  `components.private_networks` allows them for
  the operator's components that call services of its own network; tenants' components never
  get it. A refused request is `refused` (the component's failure is permanent); one the
  receiver did not answer is `unavailable`.
- Guest output (`log`) goes to the server's log with the component's name and the tenant.
  Failure messages, trap causes and standard error are cut and escaped like log lines.
- The threat model of components and the fuzz targets of the host boundary (`component_schema`,
  `component_calls`, `component_load`): [threat-model.md](../threat-model.md#webassembly-components).
- Every call is counted when it ends, the component's own failures and unusable answers
  included: `kc_component_calls_total{point, origin, outcome}` (`outcome` is `success` or the
  failure: `declined`, `unavailable`, `trapped`, `timed_out`, `answer`, `host`, ...) and
  `kc_component_call_duration_seconds{point, origin}`. `origin` is `operator` or `realm`.
  Operator components are labelled with their name. Realms' components, which tenants name,
  get `component`, `tenant_id` and `realm_id` only with `telemetry.realm_labels`, the switch
  for every per-realm label, so tenants cannot grow the label set on their own. The runtime
  reports calls through `kc_wasm::CallObserver`.
- The health report has a `components` check whenever the server runs components (a
  `components.directory`, `components.install` or `components.realms.enabled`). It is report-only: `DEGRADED` when
  calls found every slot of a runtime taken since the monitor's last round
  (`components.concurrency` or `components.realms.concurrency` too low for the load), or when
  at least `health.component_failure_percent` (default 50) of the calls of the operator's
  components failed. The failures of realms' components are left out: they are their tenants'
  concern, and one tenant's broken component would otherwise degrade every instance. The
  runtime tells the observer of every call that has to wait (`CallObserver::waited`); each
  instance counts its own calls, so each reports what it runs (m21-ha.md, Health and probes).

## Storage, instances and HA

- **Operator's components**: `components.directory` holds `<name>.wasm` files, read at startup
  (entries starting with `.` are ignored, links followed). Each is an extension named like its
  file, which provides the protocol mapper of that id; a name a compiled-in extension has
  already stops the server. They are deployment artefacts like the binary: every instance has
  the same files and settings, and a rolling update replaces them, so during a rollout old and
  new instances may run different versions of a component, as they run different binaries.
  Every instance compiles them at startup; one that does not load, or whose settings do not
  match, stops the start. Built without the feature `wasm`, a server with
  `components.directory` set refuses to start.
- **Tenants' components** are installed in a realm, not in the whole tenant: the realm's
  mappers, validators and sinks name them, its administrators manage them, and they reuse what
  every realm entity has (row-level security, the realm's cache and its invalidations, cascade
  on realm deletion). The tenant's limits and quotas count all of its realms. A module is
  stored once per realm under its SHA-256 (`ExtensionModule`, table `extension_modules`; the
  hash is base64url like `fingerprint`), and each installation (`RealmExtension`, table
  `extensions`: name unique in the realm, module hash, enabled, settings, created and updated)
  points to one of its realm; a module no installation of its realm runs is deleted in the same
  operation that stops the last one running it. Settings keep plain values and secrets apart,
  the secrets sealed with the tenant's data keys and resealed when keys rotate. Installing,
  updating, enabling and removing are transactional writes that touch the realm, so the
  invalidation bus drops the installation from every instance's cache (m2-cache.md); module
  bytes, read only to compile, bypass the cache. An update is one write of the module hash, so
  no instance ever runs half of it.
- Compiling is CPU-heavy and runs in `spawn_blocking`, once per instance and module hash,
  whichever realms install the module. The modules installations run stay in a cache of
  `components.realms.compiled_modules` entries (64), the least recently used dropped first;
  requests needing a module being compiled wait for that compilation instead of starting their
  own. Modules compiled only to be inspected (an upload, a description, an import, the check
  of an installation's settings) stay in a cache of their own (8 entries, dropped after ten
  idle minutes), so that uploads never take the place of a module that runs; a module that
  starts to run after its inspection is taken from there instead of compiling again.
- Compilations are bounded per instance and per tenant. `components.realms.concurrency`
  modules compile at once on an instance; one tenant's compilations take at most half of
  those slots, and always one, so a tenant uploading module after module leaves slots to the
  others (with a concurrency of 1 there is nothing to divide). A compilation waits for its
  slots at most `components.realms.wall_millis`: after that an upload is refused as too busy,
  and a call of the component fails as unavailable, which callers may retry (an event sink's
  delivery is `Retryable`). The slots are held until the compilation ends, also when the
  request that asked for it is gone, since the blocking work cannot be cancelled. The bound is
  per instance, like the slots of calls: each instance compiles what its own requests need.
  The component describes itself under its tenant's share of the runtime.
- An upload asks the tenant's quota of module bytes before it compiles, so a tenant at its
  quota costs the server no compilation; the upload's transaction stays open while its module
  compiles, as before. Each installation runs the shared compiled code under its own name, which its guest log
  lines carry. Because the cache is shared by every tenant, the bytes are checked against their
  hash before they compile: a module stored under another hash never runs. A component is
  compiled when it is uploaded, so a broken one is refused then, and again on each instance at
  first use. Modules are compiled from their bytes: wasmtime's `Component::deserialize` of
  precompiled code is `unsafe`, which the workspace forbids.
- Lookups by provider id are tenant-aware: a realm's components are found under its own names
  with the request's transaction, after the server's providers, so a realm can neither replace
  what others use nor reach another realm's or tenant's installations.

## Admin API

Tenants' components are off unless `components.realms.enabled`
(`KC_COMPONENTS__REALMS__ENABLED=true`): the server then creates a second engine with the
tenants' limits. Built without the feature `wasm`, a server with it set refuses to start; with
it unset, uploads are refused.

With `malware_scanning.clamd` set (`host:port`, `timeout_secs` 30), ClamAV's `clamd` scans
every uploaded module, and every module an imported document writes, admin API and `kc-server
import` alike, before it is compiled or stored; so are theme images. Content `clamd` finds
malicious is refused with `error-malware` and the signature's name, and logged as a `malware`
security event; content it cannot scan (unreachable, too slow, past its `StreamMaxLength`) is
not taken (503). Modules pulled by digest from `components.install` are the operator's choice
and are not scanned. Keycloak scans nothing.

| Operation (under `/admin/v1/realms/{realm}`) | Role | |
|---|---|---|
| `POST extension-modules` | `manage-realm` | uploads a module (`application/wasm`) |
| `GET extension-modules/{hash}` | `view-realm` | describes an uploaded module |
| `GET extensions` | `view-realm` | the realm's installations, by name |
| `POST extensions` | `manage-realm` | installs an uploaded module |
| `GET extensions/{name}` | `view-realm` | an installation, versioned (`ETag`) |
| `PUT extensions/{name}` | `manage-realm` | updates it (`If-Match`); its name cannot change |
| `DELETE extensions/{name}` | `manage-realm` | removes it |

- **Upload:** the module is compiled and asked to describe itself; one that does not compile,
  declares points it does not export, or exceeds `components.realms.module_max_bytes` is
  refused. The answer names its hash (the SHA-256 of its bytes, base64url), size, name,
  version, extension points, hosts, installation and usage schemas and secret settings. Uploading
  the same bytes again answers the same. Modules uploaded more than an hour before that no
  installation runs are deleted with each upload, so abandoned uploads do not pile up.
- **Installation:** it names a module of its realm and a name unique in the realm, which is
  never the id of a provider the server has (the built-in `email`, `log` and `webhook`, and every
  extension's), so a realm's mappers and sinks never mean a server provider and a realm's
  component never stands in for one. Settings are checked against the component's installation
  schema, keys matched like the operator's (`API_KEY` sets `apiKey`). Secret settings must be
  text; they are stored sealed and never answered: `secretSettings` names the ones that hold a
  value, a write leaving one out keeps it and `null` removes it. A kept secret goes nowhere
  else: it stays only while the module and the settings the component's hosts name
  (`{setting}`) stay the same; another module, or another URL it sends to, takes its secrets
  anew. A representation read can be written back unchanged.
- **Uses:** a client's or client scope's protocol mapper, an identity provider mapper and a
  custom validation of the user profile that name one of the realm's installations (a name the
  server does not provide) are checked when written: the installation's component must
  implement the matching point (`protocol-mapper`, `idp-mapper`, `profile-validator`), else the
  write is refused at `mapping.provider` or `…validations[i].validator`, and the use's settings
  must pass the component's usage schema, else it is refused at `mapping.config` or
  `…validations[i].config`. The component is compiled once per module, as for an upload. A
  disabled installation is checked too; providers the server has and unknown names are not, as
  before. Realm and tenant imports check the protocol mappers and identity provider mappers
  they write the same way, after installing the document's components, so a mapper may name a
  component the same document installs; refusals name the mapping in the document
  (`clients[i].protocolMappers.{name}.mapping.config`), on dry runs too, and mappers of
  entities a `skip` import keeps are not checked. Changing an installation does not recheck the
  uses naming it; each call still checks them.
- **Admin events** record uploads (`extension-modules/{hash}`) and installations
  (`extensions/{name}`) with their representations, which hold no secret.
- **HA:** modules and installations live in the store; every instance compiles what it needs
  from the stored bytes, so a request may reach any instance. A change to an installation
  reaches every instance through the invalidation bus; compiled modules are named by their
  content and never go stale. An installation never names a
  missing module (a foreign key in PostgreSQL, a check in memory): when an install races the
  deletion of an abandoned module, the write that loses is refused and can be retried.

### Running them

- **Protocol mappers:** a realm's mapper whose provider is the name of one of its installations
  runs that installation's component, with its installation settings (secrets included) and the
  mapper's settings, like an operator's component. `MapperRegistry::map_claims` takes the
  request's transaction and asks `RealmMappers` (implemented by the server's runtime) for names
  the server does not provide; the installation is read through the realm's cache. A missing or
  disabled installation, or one whose component maps no claims, maps nothing, as a mapper of an
  unknown provider does. A component that fails, or one whose module cannot be read or
  compiled, fails the token request with `server_error`.
- **Identity provider mappers:** the same for a realm's identity provider mapper:
  `IdpMappers::map` takes the login's transaction and asks `RealmIdpMappers`. A missing or
  disabled installation, or one that maps no identities, changes nothing; a failure fails the
  login like an operator's component.
- **Profile validators:** `UserProfile::checked` and `validate_checked` take the request's
  transaction; `ValidatorRegistry` asks `RealmValidators` for the validators it does not have,
  before the profile's rules run, on every path that validates a profile (registration,
  required actions, brokered first logins, the account and admin APIs, realm imports). A
  missing installation, or one that validates no values, refuses the values like an unknown
  validator; a disabled one accepts every value, as a disabled installation runs nothing; one
  that cannot be had (its module or settings no longer run) refuses them and logs why.
- **Event sinks:** a realm names its installation among its event listeners like the
  `webhook` sink. Recording an event queues it for every enabled installation the realm names
  (`RealmSinks::installed`, within the request's transaction, without compiling anything);
  the event outbox resolves the sink when it delivers, in a read-only transaction of its own
  that ends before the delivery, so no transaction waits on the component's HTTP. An event of
  an installation since disabled or removed, or one that receives no events, is given up; a
  storage failure while resolving is retried. Its outbound requests never reach private
  networks, whatever `components.private_networks` says.
- **Routes:** a component exporting `route` (world `route-component`, `log` and `http`
  imported) answers every method but `TRACE` and `CONNECT` (405) at
  `…/realms/{realm}/ext/{name}` and below: the operator's
  component of that name in every realm, else the realm's enabled installation; anything else
  is `404`. Static routes of compiled-in extensions under `/ext/` go first: their first segment
  must be fixed (a parameter there could not be told from a component's name, and the server
  refuses to start), may not be an operator's component, and is a name realms' components
  cannot take. The interface is
  the server's own, a request record in and a response record out, like `http.send` and for the
  same reasons: bounded bodies and no streams to pin. The component gets the method, the path
  below its prefix, the query, the headers, the body and its installation settings.
  - The component is found and the token checked first, and the transaction ends before the
    body is read, at most `components.request_max_bytes` (1 MiB, else `413`): a request to no
    component costs no memory, whatever its body, and no transaction waits on the component.
  - Credentials stay with the server: `Cookie`, `Authorization` and the headers of one
    connection are not passed on. A request with a valid access token of the realm passes its
    subject instead (`userId`, `username`, `clientId`, `scope`, `sessionId`); an invalid one is
    `401` before the component runs; none is anonymous.
  - Answers run in the identity provider's origin, so the server owns their security.
    - A status outside 200-599 (an informational one cannot end the exchange), a body over
      `components.http_max_bytes`, more than 64 headers or a malformed header fails the answer.
    - Only headers about the body (`Content-Type`, `-Language`, `-Disposition`, `-Encoding`,
      `-Range`, `Accept-Ranges`), caching (`Cache-Control`, `Expires`, `ETag`, `Last-Modified`,
      `Vary`, `Age`, `Pragma`), redirects and challenges (`Location`, `WWW-Authenticate`,
      `Retry-After`, `Allow`), CORS without credentials, and `x-` headers are kept. Everything
      else is dropped. Among the `x-` headers, those a reverse proxy in front of the server
      acts on instead of passing them to the browser are dropped too: `X-Accel-*` (nginx
      answers `X-Accel-Redirect` with one of its own locations, internal ones included),
      `X-Sendfile*` and `X-LIGHTTPD-*` (Apache mod_xsendfile and lighttpd answer with a file
      of the proxy's host), `X-LiteSpeed-*`, `X-Reproxy-*` and `X-Forwarded-*`. The list
      names the proxies known today: a deployment behind a proxy or CDN with control headers
      of its own should strip them from upstream answers at the proxy. That covers `Set-Cookie` (the realm's session cookies share the path),
      the server's security headers, and the headers acting on the whole origin: reporting
      (`NEL`, `Report-To`, `Reporting-Endpoints`), `Clear-Site-Data` and `Alt-Svc`.
    - Every answer gets `Content-Security-Policy: sandbox; default-src 'none'` (no scripts, a
      unique origin, no subresources) and `X-Content-Type-Options: nosniff`. A component
      serving JavaScript to the realm's users would otherwise run with the login pages' origin.
  - A component that cannot answer is `503` when it said it is unavailable, `504` past its wall
    time, `502` otherwise (`extension_failed`), and logs the reason.
  - Routes count as realm requests for the tenant's rate, and their calls show in
    `kc_component_calls_total{point="route"}`.

Keycloak has no counterpart: providers are jars the operator deploys, and the admin API only
configures them (`/admin/realms/{realm}/components`).

### Export and import

Realm and tenant documents carry the installations (`extensions`) and the modules they run
(`extensionModules`, base64), so a tenant moves between installations with its components; the
hash of every imported module is computed again from its bytes, and the module is compiled and
its settings checked as on upload (m9-export-import.md, WebAssembly components).

## Toolchain

- wasmtime 46 and later run WASI 0.3 and the component model's async functions by default
  (WASI 0.3.0 was released on 2026-06-11). `kc-wasm` uses wasmtime 50, which needs Rust 1.97:
  its `rust-version` is 1.97, the other crates keep 1.88, and the server needs 1.97 only with
  the feature `wasm`.
- The host is a crate of its own, `kc-wasm`, behind the server feature `wasm`: off for Cargo
  builds by default, on in the container image (`FEATURES="postgres wasm"`). Without
  `components.directory` the server creates no engine and runs as without the feature.
- The test component (`crates/kc-wasm/tests/guests/test-mapper`, Rust with `wit-bindgen`) is
  built by `crates/kc-wasm/tests/guests/build.sh` into `tests/fixtures/test-mapper.wasm`, which
  the tests load; its `behaviour` setting makes it loop, allocate, panic, answer garbage or
  decline, so the tests see every limit hold.
- The guest crate for Rust, `kikkuroku-extension` (`sdk/rust`, a crate of its own outside the
  workspace, built for `wasm32-wasip2`), embeds the WIT package and generates bindings with
  `wit-bindgen` in the component's crate: `bindings!(protocol_mapper, route)` builds a world
  including the named points' worlds. Each point's world exports `plugin`, whose generated export
  macros share one name, so one crate cannot hold the bindings of every world; the macro's rules
  are written by the crate's build script, one per set of points. The shared imports (`types`,
  `log`, `http`) are generated once in the crate, so its helpers (JSON documents as types,
  `Failure` from errors, logging, outbound requests) work with every component's bindings, and
  a component imports only what it calls. The examples, one per point and `kafka_events`, are built into
  `crates/kc-wasm/tests/fixtures/examples` (`sdk/rust/build-examples.sh`) and run by the host's
  tests. Writing components: `docs/extensions.md`. Other languages use their own component
  tooling against `wit/`.
- JavaScript goes through jco (`sdk/js`, pinned in `package.json`) with its QuickJS backend: a
  1.4 MiB component that maps a token within realms' default limits (10 ms of CPU, 16 MiB). The
  default StarlingMonkey backend makes 12 MiB, over `components.realms.module_max_bytes`, and
  imports `wasi:http` unless its HTTP features are disabled; the server links only WASI 0.2's
  other interfaces, so such a component is refused when it is loaded.

## Installing by reference

The operator installs components as Grafana installs plugins (`GF_PLUGINS_PREINSTALL`): by name
and reference, without copying files into the image.

```toml
[components.install]
kafka-events = "ghcr.io/acme/kafka-events:1.0.0@sha256:5e8d…"

[components.registries.github]
host = "ghcr.io"
username = "acme-bot"
password = "file:/run/secrets/ghcr-token"
```

- **References:**
  - Each entry is an extension named like its key (`_` standing for `-`, as in
    `KC_COMPONENTS__INSTALL__KAFKA_EVENTS`), configured in `[extensions.<name>]` like a file of
    `components.directory`.
  - A reference names its registry and is pinned by the digest of its manifest; one without a
    digest is refused, so every instance runs the same bytes and a moved tag changes nothing.
- **Pulling,** when the server starts, before it serves, every component at once (a start
  takes as long as the slowest pull, not their sum):
  - the manifest is fetched by its digest and checked against it (an index is refused: pin
    the component's manifest);
  - then its one `application/wasm` layer, as `wkg oci push` and `oras push` write Wasm
    artifacts, checked against the layer's digest, at most 64 MiB;
  - registries answer with the distribution specification's token challenge (the token
    endpoint gets the registry's credentials) or ask for Basic credentials;
  - `https` only, unless the registry is `insecure`; redirects to the storage of blobs are
    followed within the scheme.
- **Registries:** `[components.registries.<name>]` gives a `host` (with its port, as
  references name it, its case aside), `username` and `password` (`env:` and `file:` references), and
  `insecure` for `http`. Names are the operator's, since hosts cannot be spelt in variable
  names.
- **Failures:**
  - an unreachable registry, `429` and `5xx` are retried four times, after 1, 2 and 4 s;
  - anything else (a refusal, a digest that does not match, no Wasm layer) fails at once;
  - a component that cannot be pulled stops the server, as a broken file in
    `components.directory` does, and Kubernetes starts the pod again.
- **Storage and HA:** the bytes stay in memory, so the image stays read-only and needs no
  volume; every start pulls again. Every instance pulls the same digest.
- **Helm:** `config.components.install` and `config.components.registries` in the chart's
  values, with secrets as references to `extraEnv` or mounted files.
- **Later:** realms uploading by reference from registries the operator allows; signatures
  (cosign) with the supply-chain work of M22; publishing the examples once CI exists.

## Kafka

Kafka comes as the guest crate's example `kafka_events`, not as a producer in the server (the
M10 plan had one behind a Cargo feature). Components have no sockets, so it produces through
the Kafka REST API v2, which the Strimzi Kafka Bridge, Confluent REST Proxy and Redpanda serve.
The server then holds no Kafka client and no librdkafka, and installing Kafka is installing a
component:
- **Configuration:** the event outbox, its retries and at-least-once delivery stay the server's.
- **Producer:** acknowledgements, idempotence and TLS to the brokers are the proxy's
  configuration.
- **Records:** keyed `<tenant>/<realm>`, so a realm's events keep their order, optionally on a
  topic per tenant.
- **Not covered:** mTLS from the server to the proxy (the host's client presents no
  certificate) and sealing records (AES-GCM in the plan), which a component could add.

How to install it: `docs/extensions.md`, "Kafka".

## Measured

`cargo run --release -p kc-wasm --example overhead` with the test component and the default
limits, on the machine of the M21 load tests:

| | |
|---|---|
| Compiling and describing the component (once per instance, at startup) | 147 ms |
| One call at a time (5,000): mean, p50, p99 | 40 µs, 38 µs, 52 µs |
| 16 tasks, 16,000 calls | 107,600 calls/s |

A call includes a fresh instance from the pool, the subject and token as JSON both ways, the
component's work and the settings checks. A refresh costs the server 2.97 ms of CPU
(m21-ha.md), so one component mapper adds about 1.3 % to a token.

## Not decided yet

- Whether the token and event payloads stay JSON or become WIT records once the worlds settle.
- Fuel (a deterministic instruction budget, as Shopify Functions use) besides epochs; fuel costs
  CPU on every call.
