---
title: "Writing extensions"
---

Kikkuroku runs extensions as WebAssembly components: a component is a `.wasm` file the server
compiles and calls through the interfaces of the WIT package `kikkuroku:extension` (`wit/`). A
component sees only what a call passes in; it has no file system, environment or sockets, and
sends HTTP only through the server. How the server runs components and why is in
`docs/migration/m24-wasm-extensions.md`; this page is about writing them.

## Extension points

A component implements one or more extension points; for each, it exports the point's interface
and lists the point in its metadata.

| Point | Interface | Called | Answers |
|---|---|---|---|
| Protocol mapper | `protocol-mapper.map-claims` | while a token is built, for each mapper naming the component | the token's claims and audiences |
| Identity provider mapper | `idp-mapper.map-identity` | when a brokered login creates or updates the account | the account: username, e-mail, names, attributes |
| Profile validator | `profile-validator.check-value` | for each value of an attribute validated with the component | nothing, or a violation (message key and arguments) |
| Event sink | `event-sink.deliver` | for each event of the realms naming it, at least once, after commit | nothing; `unavailable` is retried later |
| Route | `route.handle` | for requests to `…/realms/{realm}/ext/{name}` and below | the HTTP answer |
| Authenticator | `authenticator.authenticate`, `authenticator.action` | at the step of a login flow naming the component, and for the answer to its page | a decision: success, a page to show (and what to keep until the answer), a wrong answer, skip, deny |
| Required action | `required-action.triggered`, `required-action.ask`, `required-action.process` | for each action the realm registered of the component, at every login, and for the answer to its page | whether it is due; a decision: completed, a page to show, skipped, refused |

Every component also exports `plugin.describe`, answered once when the server loads it:

- `name`, `version`: one line of at most 128 characters each;
- `points`: exactly the points whose interfaces it exports;
- `installation-schema`: the JSON Schema of its installation settings, with secret settings
  marked `"writeOnly": true`;
- `usage-schema`: the JSON Schema of the settings of each use (a mapper's or a validation's
  settings), an object of string values;
- `hosts`: the hosts it sends HTTP to, `*.example.com` for subdomains; at most 64. `{url}` stands
  for the host of the URL in the installation setting `url` (a property of the installation
  schema that is not secret): a component that sends where it is told declares that, and whoever
  installs it sets `url`, without rebuilding it.

A schema is at most 64 KiB and self-contained: `$ref` and `$schema` outside it are not
resolved. Its regular expressions (at most 32) use Rust's `regex` syntax, which has no
lookaround or backreferences.

Installation settings come with every call as a JSON document; the server checks them against
the schema when they are written, and usage settings before every call.

The operator's components are listed by name at each point they implement in `providers` of
`GET /v1/server-info` (m4-server.md, provider registry).

## Rust

The guest crate `kikkuroku-extension` (`sdk/rust`) generates the bindings and reads the server's
documents. A component is a `cdylib`:

```toml
[lib]
crate-type = ["cdylib"]

[dependencies]
kikkuroku-extension = { git = "<this repository>" }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
```

At the crate's root, `kikkuroku_extension::bindings!` names the points, in the order
`protocol_mapper, idp_mapper, profile_validator, event_sink, route, authenticator,
required_action`. It generates the module
`plugin`, one module per point with the trait to implement and its records, and `export!`:

```rust
kikkuroku_extension::bindings!(protocol_mapper);

use kikkuroku_extension::json;
use kikkuroku_extension::payload::Subject;
use kikkuroku_extension::types::Failure;
use plugin::{ExtensionPoint, Metadata};
use protocol_mapper::{Mapping, Token};

struct Mapper;

impl plugin::Guest for Mapper {
    fn describe() -> Metadata {
        Metadata {
            name: "department".to_owned(),
            version: "1.0.0".to_owned(),
            points: vec![ExtensionPoint::ProtocolMapper],
            installation_schema: None,
            usage_schema: None,
            hosts: Vec::new(),
        }
    }
}

impl protocol_mapper::Guest for Mapper {
    fn map_claims(mapping: Mapping) -> Result<Token, Failure> {
        let subject: Subject = json::parse(&mapping.subject)?;
        let claims: serde_json::Map<_, _> = json::object(&mapping.token.claims)?
            .into_iter()
            .chain(subject.user.attribute("department").map(|department| {
                ("department".to_owned(), department.into())
            }))
            .collect();
        Ok(Token { claims: json::write(&claims)?, ..mapping.token })
    }
}

export!(Mapper);
```

Build it with `cargo build --release --target wasm32-wasip2` (`rustup target add
wasm32-wasip2`); `target/wasm32-wasip2/release/<crate>.wasm` is the component. A release profile
with `lto = true`, `opt-level = "s"` and `strip = true` keeps it small (the examples are
110-160 KiB).

What the crate offers besides the bindings:

- `json`: `parse` reads a document (installation settings, a subject) as your own type, `object`
  and `write` read and write JSON objects such as claims, `setting` finds a usage setting.
- `payload`: the server's documents as types: `Subject` (a token's user, client, roles, groups,
  organizations, session), `User` (an authenticator's user), `Identity` (what an identity
  provider said), `Event` (an event as webhooks receive it) and `Caller` (a route's token
  subject). Members later servers add are ignored.
- `failure`: `?` turns JSON errors into `invalid` and HTTP errors into `invalid` (refused
  requests) or `unavailable`.
- `logging`: lines for the server's log, which adds the tenant and the component.
- `outbound`: `post_json` and `get` through the server, for event sinks, routes and
  authenticators; `http::send` for anything else.

A component importing an interface its points do not have (`http` in a protocol mapper) is
refused when it is loaded; the crate's bindings import only what the component uses.

The examples in `sdk/rust/examples` build with `cargo build --release --target
wasm32-wasip2 --examples`; the server's tests run them (`crates/kc-wasm/tests/integration/
examples.rs`, rebuilt by `sdk/rust/build-examples.sh`):

| Example | Point | Does |
|---|---|---|
| `attribute_claim` | protocol mapper | copies a user attribute into a claim, with a prefix |
| `claim_attributes` | identity provider mapper | copies what the provider claimed into an attribute |
| `email_domain` | profile validator | takes e-mail addresses of the listed domains |
| `admin_audit` | event sink | sends admin events to the audit service at its `url`, with a secret token |
| `kafka_events` | event sink | produces events to Kafka through its REST API (below) |
| `whoami` | route | answers who calls, from the request's access token |
| `push_approval` | authenticator | a login step the user approves on their phone, through an approval service at its `url` |
| `consent_record` | required action | asks users to accept the terms' current version, kept by a consent service at its `url` |

### Kafka

`kafka_events` produces every event the realm's listeners get to a Kafka topic, through the
Kafka REST API v2 that the Strimzi Kafka Bridge, Confluent REST Proxy and Redpanda's HTTP proxy
serve. Components send only HTTP, through the server, so the server holds no Kafka client.

- **Settings:** `url` (the REST API, whose host the component may reach), `topic`,
  `topicPerTenant` (`<topic>.<tenant id>`), and the secret `authorization` (the
  `Authorization` header the API takes, such as `Basic …`).
- **Records:** one per event, the event document as its JSON value, keyed `<tenant>/<realm>`, so
  a realm's events stay in order in one partition.
- **Delivery:** at least once. A redelivered event carries the same `event.id`, by which
  consumers drop duplicates. Acknowledgements (`acks=all`) and idempotence are the proxy's
  producer settings.
- **Failures:** a missing topic (`404`) is refused; an unwritten record, `429` and `5xx` are
  `unavailable`, and the outbox delivers them again.
- **Where it sends:** a realm's installation reaches only a public `https` API. The operator's
  may use an API in its own network with `components.private_networks`, and `http` with
  `components.allow_http`. As `kafka-events.wasm` in `components.directory`:

```toml
[extensions.kafka-events]
url = "http://kafka-bridge.kafka.svc:8080"
topic = "kikkuroku-events"
authorization = "file:/run/secrets/kafka-bridge-authorization"
```

## JavaScript

[jco](https://github.com/bytecodealliance/jco) turns a JavaScript module into a component. Its
QuickJS backend embeds a small engine: the components are about 1.4 MiB and run within the
limits of realms' components by default. The default StarlingMonkey backend makes about 12 MiB,
more than realms may upload by default, and imports `wasi:http`, which the server does not
link, unless built with `--disable http fetch-event`.

```sh
npm install --save-dev @bytecodealliance/jco
npx jco componentize mapper.js --wit wit/extension.wit --world-name protocol-mapper-component \
    --backend qjs --backend-qjs-disable-async -o mapper.wasm
```

The module exports `plugin` and an object per point (`protocolMapper`, `idpMapper`,
`profileValidator`, `eventSink`, `route`) with the interface's functions in camel case. Records
are objects with camel-case members, a `list<tuple<string, string>>` an array of pairs, an absent
`option` `undefined`, an enum value its WIT name (`'protocol-mapper'`), a variant
`{tag, val}`. A function answers its `failure` by throwing it, e.g. `throw {tag: 'unavailable',
val: 'the directory is down'}`. Imports come from their interfaces:
`import { log } from 'kikkuroku:extension/log@0.1.0'`.

`sdk/js/examples/attribute-claim.js` is the Rust example `attribute_claim` in JavaScript;
`sdk/js/build.sh` builds it into the server's test fixtures, and the server's tests run it with
the limits of realms' components (10 ms of CPU, 16 MiB of memory).

## Other languages

Any toolchain producing a WebAssembly component for the WIT package works: point it at `wit/`
and one of its worlds (`protocol-mapper-component`, `idp-mapper-component`,
`profile-validator-component`, `event-sink-component`, `route-component`,
`authenticator-component`, `required-action-component`), or a world including
several.

| Language | Toolchain | State |
|---|---|---|
| Rust | `wasm32-wasip2`, the SDK in `sdk/rust` | every extension point, tested |
| JavaScript | jco with QuickJS | tested (`sdk/js`) |
| Scala 2.13 | scala-wasm, `wit-bindgen-scala` 0.1.0 | tested (`sdk/scala`); runs on Wasm GC |
| Scala 3 | scala-wasm | not yet: WIT exports are read by the Scala 2 compiler plugin only, so a Scala 3 build exports nothing |

Languages compiled to Wasm GC (Scala, Kotlin, Dart) keep their objects on a garbage-collected
heap that `components.memory_mib` bounds; with the copying collector, live objects get about
half of it.

## Authenticators

A component exporting `authenticator` is a step of login flows, named like the component. The
server asks `requires-user` once, when it loads the component: a step that needs the user runs
only after an earlier one identified them. Each call gets the step's settings (checked against
the usage schema when the flow is written), the client id, the user (`payload::User`, never
credentials), the locales its pages should be in, most preferred first, and what the step kept.

`authenticate` runs when the flow reaches the step, `action` with the fields submitted from the
step's page. Both answer a decision:

- `challenge(page, state)`: show `page`, and keep `state` (at most 32 entries of 1,024
  characters) until the answer;
- `failed(page, state)`: the answer was wrong; the page comes back, and brute-force detection
  counts a failed second factor of the user;
- `success`; `identified(username)` for a step that learns who logs in; `attempted` when the step
  does not apply; `denied` to end the login.

A page is data, not markup: a title, an optional message (`error` when it tells what went
wrong), fields (`text`, `password`, `code`, `email`, `number`, `checkbox`, `select`) and the
submit button's text; at most 16 fields, 64 options to a select and 1,024 characters to a text.
The theme shows it with the realm's look; texts are shown as they are, so the component writes
them in the first locale it has texts for. `sdk/rust/examples/push_approval.rs` is a complete
step. The operator's authenticators are steps of every realm; a realm's installation is a step of
that realm's flows, under the installation's name, checked against its usage schema when a flow
naming it is written.

## Required actions

A component exporting `required-action` performs a required action of the realms that
register it (`POST /authentication/required-actions` with the component's name as `provider`).
At every login the server asks `triggered` whether it is due though neither the user nor the
login lists it; when due, `ask` answers what the action asks of the user, usually a page, and
`process` judges the answer: `completed`, `challenge(page, state)`, `skipped` (it stays pending)
or `refused` (the login cannot complete). The pages are those of authenticators (module
`pages`); the call carries the user, the settings the realm registered the action with, the
locales and, when an application asked for the action (`kc_action=alias:parameter`), the
parameter. Components do not change users: what an action records lives in its own service
(`sdk/rust/examples/consent_record.rs`).

## Failures

A call answers `invalid` (the input cannot be handled; the same call fails the same way),
`unavailable` (something the component depends on is down; a later call may pass) or `refused`
(the component declines). A failing protocol mapper fails the token request, a failing identity
provider mapper the login, and a failing validator refuses the value; an event sink's
`unavailable` deliveries are retried, the others given up; a route answers `503` for
`unavailable`, `504` past its wall time and `502` otherwise; a failing authenticator fails the
login with a server error, never letting the user through, as does a failing required action. A component that traps (a panic,
running out of memory or time) counts as failed; its standard error, up to 4 KiB, is logged with
the trap.

## Limits

Each call runs in a fresh instance with a memory limit, a CPU time and a wall time, and at most
a few HTTP requests of bounded size, `https` only, to the declared hosts; tenants' components
never reach private networks. The operator sets the limits (`[components]`,
`[components.realms]`). Keep calls short: protocol mappers and validators run while users wait.

- A call writes at most 32 log lines, each cut at 1,024 characters.
- Requests and route answers carry at most 64 headers.
- A route answer keeps only headers about its body, caching, redirects, challenges and CORS
  without credentials, and `x-` headers. Cookies and headers acting on the server's whole
  origin are dropped (`docs/migration/m24-wasm-extensions.md`, "Running them").

## Installing

- **The operator's components:** `<name>.wasm` in `components.directory` is the extension
  `<name>`, in every realm; its installation settings are `[extensions.<name>]`
  (`KC_EXTENSIONS__<NAME>__<KEY>`, `_` standing for `-`), secret ones may be `env:` or `file:`
  references.
- **By reference**, as Grafana installs plugins: `[components.install]` maps `<name>` to an OCI
  reference pinned by digest (`ghcr.io/acme/kafka-events:1.0.0@sha256:…`), pulled when the
  server starts, with credentials in `[components.registries.<name>]`. Push a component with
  `wkg oci push` or `oras push` (one `application/wasm` layer); see
  `docs/migration/m24-wasm-extensions.md`, "Installing by reference".
- **A realm's components**, with `components.realms.enabled`: upload the module
  (`POST /admin/v1/realms/{realm}/extension-modules`, `application/wasm`), then install it under a
  name with its settings (`POST …/extensions`, `{"name", "module": "<hash>", "settings"}`).
  Secret settings are never answered again.

Then name the component where the realm uses it:

- a protocol mapper: `{"mapping": {"type": "custom", "provider": "<name>", "config": {…}},
  "targets": ["access_token"]}` on a client or client scope;
- an identity provider mapper: `{"name": "…", "mapping": {"type": "custom", "provider":
  "<name>", "config": {…}}}`;
- a validation of a user profile attribute: `{"type": "custom", "validator": "<name>",
  "config": {…}}`;
- an event sink: the realm's event listeners (`PUT …/settings/events`, `{"listeners":
  ["<name>"]}`);
- a route: nothing; it answers at `…/realms/{realm}/ext/<name>/`.

Realm and tenant documents carry a realm's components (`docs/migration/m9-export-import.md`).
