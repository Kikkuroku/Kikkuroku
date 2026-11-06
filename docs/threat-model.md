# Threat model

One entry per surface (M22 in `ROADMAP.md`). An entry names what crosses the surface, what is
defended and against whom, each threat with what stops it and what shows it does, and what
remains open. Entries so far: WebAssembly components. To come: login pages, the token
endpoint, the admin API, brokering, SAML and LDAP.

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
| Escaping the sandbox | <ul><li>wasmtime with Cranelift; host code without `unsafe` (`unsafe_code = "forbid"`).</li><li>WASI without files, environment, sockets or name lookups.</li><li>The server's interfaces are the only ones linked; a component importing anything else is refused when loaded.</li></ul> | `kc-wasm` tests; `component_load` fuzz target |
| CPU exhaustion | <ul><li>A CPU budget per call in epoch ticks; the call yields to tokio at every tick.</li><li>A wall time around the whole call, and slots bounding concurrent calls.</li><li>A tenant's share (`limits.extension_concurrency`, `extension_cpu_millis`, `extension_memory_mib`): its calls hold slots of its own besides the runtime's, and run with its CPU and memory, never more than the runtime's.</li><li>The host's own work on an answer is linear in its size: claims are replaced in one step, headers are bounded, and settings schemas match regular expressions with the linear-time `regex` engine (no lookaround or backreferences).</li></ul> | `kc-wasm` tests (`loop`, `share`); `settings` tests (a backtracking pattern over 100,000 characters); `realm_components::limits` tests |
| Memory exhaustion | <ul><li>A memory limit per instance; growing past it traps.</li><li>The pooling allocator is sized to concurrency × memory, with instances and tables bounded per component.</li><li>A settings schema is at most 64 KiB, with at most 32 regular expressions of 64 KiB each, compiled and while matching.</li></ul> | `kc-wasm` tests (`allocate`); `settings` tests |
| Costly compilation | <ul><li>Modules are size-limited (8 MiB for realms by default).</li><li>Compiling runs on the blocking pool, bounded by `components.realms.concurrency`.</li><li>Compiled modules are cached by SHA-256 hash.</li></ul> | admin API tests |
| Crashing the host with an answer | <ul><li>Answers are data, checked before use: statuses in 100–599, bodies within the HTTP limit.</li><li>At most 64 headers in a route answer and in an outbound request.</li><li>Header names and values must be valid; claims must be a JSON object; e-mail addresses are parsed.</li><li>The server builds header maps with `try_append`, so the limit of `http`'s header map is an error, not a panic.</li></ul> | `route` and `outbound` tests; `routes::components` tests (40,000 header names); `component_calls` fuzz target |
| Requests into private networks (SSRF) | <ul><li>Only hosts declared in `describe` (at most 64, of a DNS name's length) or set by whoever installs the component, through the installation setting a declared `{setting}` names. A realm's installation sets hosts only for its own components, which still reach only public addresses over `https`.</li><li>`https` only; no redirects, no proxy.</li><li>The resolver hands out public addresses only, and the client connects to the address that was checked.</li><li>IPv6 addresses must be global unicast (`2000::/3`) outside protocol assignments (Teredo included) and documentation.</li><li>NAT64 (`64:ff9b::/96`) and 6to4 (`2002::/16`) addresses count by the IPv4 address they embed.</li></ul> | `outbound` tests, with a property test of every IPv4 address in its IPv6 forms; `kc-wasm` and server route tests; `component_calls` fuzz target |
| Settings schemas reaching out | <ul><li>`$ref` and `$schema` outside the schema are not resolved, whatever features the `jsonschema` crate is built with: a schema reads no file and sends no request.</li></ul> | `settings` tests; `component_schema` fuzz target |
| Taking over the server's origin | <ul><li>Route answers keep only headers about the body, caching, redirects, challenges, CORS without credentials, and `x-` headers.</li><li>Every answer gets `Content-Security-Policy: sandbox; default-src 'none'` and `X-Content-Type-Options: nosniff`.</li><li>Requests reach the component without `Cookie` or `Authorization`, with the token's subject instead.</li></ul> | `routes::components` tests; server route tests |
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
  routes delays other tenants' calls up to their wall time. The share bounds a tenant's calls
  on each instance, not across instances.
- **Redirects.** Route answers may redirect anywhere (`Location`): an open redirect on the
  server's domain, which components need for flows of their own.
- **Answers bounded only by the component's memory.** Large claims, attributes, verdict messages
  and route bodies within the HTTP limit shape only the component's own realm.
- **wasmtime's own vulnerabilities.** Keeping it current is part of the supply-chain work in M22.
- **Who published a component.** A digest proves the bytes are the ones pinned, not who built
  them. Signatures (cosign) come with the supply-chain work of M22.
