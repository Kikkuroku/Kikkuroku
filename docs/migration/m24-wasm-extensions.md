# M24 — Extensions as WebAssembly components (design)

Keycloak is extended with Java providers that run inside its JVM. keycloak-rs has compiled-in
Rust extensions (m4-server.md), which need a binary of their own. This stage adds a second kind:
WebAssembly components that the operator installs for the whole installation and that tenants
install for themselves, at runtime, without a restart. Both kinds implement the same traits, so
the core does not tell them apart. Decision 16 of the roadmap.

Status: design. The sections below say what is decided and what the first spike settles.

## Keycloak

| Keycloak | keycloak-rs |
|----------|-------------|
| Providers: `ProviderFactory` classes of an SPI in JARs under `providers/`, found through `META-INF/services` at `kc.sh build`, running in the server's JVM with its full rights | compiled-in `Extension`s (unchanged), and components: `.wasm` files implementing worlds of the WIT package `kikkuroku:extension`, run by wasmtime in a sandbox |
| Installed by the operator only; adding or updating one needs a build and a restart of every node | the operator installs components from a directory read at startup; tenants install their own through the admin API, active on every instance without a restart |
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
| user profile `Validator` | `CustomValidator` | `profile-validator` | 1 | yes |
| `EventListenerProvider` | `EventSink`, `EventListener` | `event-sink` | 2 | yes |
| `RealmResourceProvider` | realm routes | `wasi:http/incoming-handler` under `…/realms/{realm}/ext/{name}/` | 2 | yes |
| `Authenticator`, `RequiredActionProvider` | flow steps, required actions | `authenticator`, `required-action` | 3, after the page renderer (M7, decision 6) | yes |
| `UserStorageProvider` | `UserFederation` | `user-federation` | 3 | yes |
| client policy conditions and executors, authorization policies | (M17, M20) | later | later | yes |
| `PasswordHashProvider` | `HashVerifier` | none | — | — |
| admin permissions | `AdminAuthorizer` | none | — | — |

Password hashing stays compiled-in: it is the most CPU-heavy path and runs before a user is
known. Admin authorization stays compiled-in: it decides across tenants.

`CustomMapper::map` and `CustomValidator::check` are synchronous today. A component call is
asynchronous (it yields to tokio while it runs, see Limits), so both traits become `async` first;
the token and profile pipelines await them.

## Components and their worlds

The WIT package `kikkuroku:extension@0.1.0` lives in `wit/` and is versioned with semver. Every
world exports `plugin.describe`, which answers once, at installation:

- name and version;
- the worlds it implements;
- the JSON Schema of its installation settings and of its settings per use, with secret fields
  marked `"writeOnly": true`;
- the hosts it calls over HTTP.

Calls pass what the trait passes: the tenant, realm and request id, the installation settings,
the settings of this use, and the subject (a mapper's token and user, a validator's value, an
event). Tokens and events cross as JSON, so the WIT stays stable while the model grows; the rest
are WIT records. Failures are a WIT variant: `invalid` (the input is wrong), `unavailable` (try
again later, e.g. a receiver is down) and `refused`.

Imports: `kikkuroku:extension/log` (into `tracing`, with tenant and component, rate-limited),
`wasi:random`, `wasi:clocks`, and for the worlds that may do I/O (`idp-mapper`, `event-sink`,
routes, later steps and federation) `wasi:http/outgoing-handler`. Nothing else is linked:
a component importing anything else is refused when installed.

Components hold no state between calls: every call gets a fresh instance. What a component has
to remember lives in its own service, called over HTTP. So every instance of the server answers
the same, whichever one a request reaches.

## Configuration

Two levels, as in Keycloak:

1. **Installation settings**, once per installed component.
   - The operator's components read them like compiled-in extensions: `[extensions.<name>]` in
     the file, `KC_EXTENSIONS__<NAME>__<KEY>` in the environment, so every deployment way
     (TOML, Helm `config`, systemd credentials, Kubernetes secrets as variables) works
     unchanged. Secret fields take `env:VARIABLE` and `file:/path` references, resolved by the
     host when the configuration loads. A section that does not match the component's schema
     stops the server, as for compiled-in extensions.
   - Tenants' components get them through the admin API, stored with the installation. Secret
     fields are sealed with the store's data keys (m3-crypto.md) and never answered back.
     References are refused: a tenant must not read the server's environment or files.
2. **Settings per use**: the string maps a protocol mapper, IdP mapper or validator already
   carries. The admin API checks them against the component's schema when they are written.

A component never sees the process environment: its WASI environment is empty. What it may know
of the server (public URL, tenant, realm) comes with each call.

## Isolation and limits

One wasmtime `Engine` per server, with the pooling allocator and epoch interruption. A ticker
thread advances the epoch every millisecond.

| Limit | Tenants (default) | Operator (default) |
|-------|-------------------|--------------------|
| CPU per call: mappers and validators | 10 ms | 50 ms |
| CPU per call: IdP mappers, event sinks, routes | 100 ms | 1 s |
| Wall time per call, including outbound HTTP | 5 s | 30 s |
| Memory per instance | 16 MiB | 128 MiB |
| Size of a component | 8 MiB | 64 MiB |
| Concurrent calls per tenant | 8 | — |
| Components per tenant | 20 (`limits.extensions`) | — |
| Outbound requests per call, answer size | 4, 1 MiB | 16, 8 MiB |

These are proposals; the spike measures them. Each is configurable server-wide, and the tenant
ones also per tenant, like the other tenant limits (m21-ha.md).

- A call that runs past its CPU budget traps; one that waits past its wall time is cancelled.
  Both become the trait's error, never a panic. Mappers and validators fail closed: the token
  request or the profile update fails with a server error naming the component in the log. An
  event sink's failure is `Retryable`, so the outbox delivers again.
- Calls run in wasmtime's async mode and yield to tokio at every epoch tick, so a busy component
  never holds a worker thread.
- Outbound HTTP goes through the host's client: `https` only, the hosts the component declared
  and its installation allows, no redirects, the size and time limits above. For tenants'
  components the host resolves the name itself and refuses loopback, private, link-local and
  metadata addresses, then connects to the address it checked (no DNS rebinding).
- Guest output (`log`) is rate-limited per component; metrics count calls, traps, timeouts and
  CPU per tenant and component.

## Storage, instances and HA

- **Operator's components**: `extensions.directory` holds `<name>.wasm` files, read at startup
  like the import directory. They are deployment artefacts like the binary: every instance has
  the same files, and a rolling update replaces them.
- **Tenants' components**: modules are stored once by their SHA-256 (`extension_modules`), and
  each installation (`extensions`: tenant, name, module hash, enabled, settings, version) points
  to one. Rows are tenant data under row-level security. Installing, updating, enabling and
  removing are transactional writes with admin events, published on the invalidation bus like
  every other change (m2-cache.md), so every instance stops using the old module at once. An
  update is one write of the module hash, so no instance ever runs half of it.
- Compiling is CPU-heavy and runs in `spawn_blocking`, once per instance and module hash, kept
  in a bounded cache. A component is compiled when it is installed, so a broken one is refused
  then, and again on each instance at first use. Modules are compiled from their bytes:
  wasmtime's `Component::deserialize` of precompiled code is `unsafe`, which the workspace
  forbids.
- Lookups by provider id are tenant-aware: a tenant's components are found under its own names,
  never under the id of a built-in or operator provider, so a tenant cannot replace what other
  tenants use.

## Toolchain

- wasmtime 46 and later run WASI 0.3 and the component model's async functions by default
  (WASI 0.3.0 was released on 2026-06-11). wasmtime 50 needs Rust 1.97, so the workspace's
  `rust-version` moves from 1.88 to 1.97.
- The host is a crate of its own, `kc-wasm`, behind the server feature `wasm`.
- A guest crate for Rust (`kikkuroku-extension`, built on `wit-bindgen`) and examples in Rust
  and JavaScript come with the first world. Other languages use their own component tooling
  against `wit/`.

## Not decided yet

- Whether the token and event payloads stay JSON or become WIT records once the worlds settle.
- Fuel (a deterministic instruction budget, as Shopify Functions use) besides epochs; fuel costs
  CPU on every call.
- Tenants' components in tenant documents (export/import, m9-export-import.md): the module bytes
  or only its hash and a source.
