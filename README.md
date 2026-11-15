# keycloak-rs

A rewrite of [Keycloak](https://github.com/keycloak/keycloak) in Rust (tokio), multi-tenant by
design: a **tenant** owns realms and every entity carries its `tenant_id`. Keycloak's concepts,
none of its legacy. See [ROADMAP.md](ROADMAP.md) and [docs/migration](docs/migration/README.md);
applications moving from Keycloak: [docs/migrating-applications.md](docs/migrating-applications.md).
The documentation is a site as well: `site/` renders `docs/` with diagrams of every flow
([site/README.md](site/README.md)).

```
crates/
  kc-model             entities, contexts, typed ids, validated names, realm settings
  kc-storage           storage SPI: tenant-bound transactions, repositories, conformance testkit
  kc-storage-memory    persistent-data-structure backend (tests, development)
  kc-storage-postgres  PostgreSQL backend with row-level security
  kc-cache             read-through cache decorator for any store
  kc-crypto            password/secret hashing, OTP, realm keys, JWK/JWKS, JWS, WebAuthn ceremonies
  kc-core              effective roles, realm blueprint, provisioning, password policy, user profile
  kc-oidc              OAuth 2.1 / OIDC: mappers, tokens, client auth, grants, endpoints, logout
  kc-authn             authentication flows: engine, authenticators, conditions, required actions
  kc-login             browser login: authorization request → flow → consent → code, devices
  kc-broker            identity brokering: IdP connectors, first broker login, IdP mappers
  kc-theme             login pages: renderer port, built-in localized theme (en, pl)
  kc-email             e-mail port, SMTP adapter, localized templates
  kc-admin-api         admin REST API (/admin/v1): own JSON, authorization, admin events, OpenAPI
  kc-admin-compat      Keycloak's admin REST API over kc-admin-api (optional feature keycloak-compat)
  kc-server            HTTP server: config, tenancy, routes, cookies, jobs, metrics, tracing
```

Sign in through the browser (after creating a client with a redirect URI):
`/t/acme/realms/main/protocol/openid-connect/auth?client_id=…&response_type=code&…`; discovery is
at `/t/acme/realms/main/.well-known/openid-configuration`.

```rust
let store = MemoryStore::new();
let tenant = Tenant::new(TenantId::generate(), "acme".parse()?, Utc::now());
let realm_id = RealmId::generate();
let keys = default_keys(tenant.context().realm(realm_id), Utc::now())?;
let (tenant, realm) = provision_tenant(&store, tenant, realm_id, "main".parse()?, keys).await?;

let tx = store.begin(tenant.context()).await?;
let alice = User::new(UserId::generate(), realm.context(), "alice".parse()?, Utc::now())
    .with_email("alice@example.com".parse()?, true);
tx.users().create(alice).await?;
tx.commit().await?;
```

Run the server (in-memory storage, path-based tenants):

```sh
KC_BOOTSTRAP__ADMIN_USERNAME=admin KC_BOOTSTRAP__ADMIN_PASSWORD=change-me \
KC_BOOTSTRAP__ADMIN_CLIENT__CLIENT_ID=automation \
KC_BOOTSTRAP__ADMIN_CLIENT__SECRET=change-me-to-32-or-more-characters \
  cargo run -p kc-server
curl localhost:8080/t/system/realms/master/protocol/openid-connect/certs
```

Admin token for automation, then the admin API:

```sh
TOKEN=$(curl -s localhost:8080/t/system/realms/master/protocol/openid-connect/token \
  -d grant_type=client_credentials -d client_id=automation -d client_secret=change-me-to-32-or-more-characters | jq -r .access_token)
curl -H "Authorization: Bearer $TOKEN" localhost:8080/t/system/admin/v1/realms/master
```

People sign in with the device grant of the built-in `admin-cli` client:
`curl localhost:8080/t/system/realms/master/protocol/openid-connect/auth/device -d client_id=admin-cli`,
open `verification_uri_complete`, sign in as `admin`, then poll the token endpoint with
`grant_type=urn:ietf:params:oauth:grant-type:device_code`.

The admin API's OpenAPI 3.1 document is generated from the code (the route table and the
representation types), so it is not committed; releases attach it. To get it:

```sh
# without a server; the document lists no servers, as they depend on tenant resolution
cargo run -q -p kc-admin-api --example openapi > admin-v1.json

# from a running server, with the tenants' URLs as servers; Swagger UI is optional
KC_ADMIN__OPENAPI=true KC_ADMIN__SWAGGER_UI=true cargo run -p kc-server
curl localhost:8080/admin/v1/openapi.json   # Swagger UI: http://localhost:8080/admin/v1/swagger-ui
```

A local playground with a demo realm, a demo app and Mailpit for e-mails:
`cargo run -p kc-server --no-default-features --example demo` and
`python3 crates/kc-server/examples/demo-app.py` (see the example's header).

With PostgreSQL: `KC_STORAGE__KIND=postgres KC_STORAGE__URL=postgres://kc_app:...@host/kc` (the
role must own the schema and must not be superuser or `BYPASSRLS`). Secret settings, such as this
URL or the bootstrap password, may name where the value is instead:
`KC_STORAGE__URL=file:/run/secrets/database-url` or `KC_BOOTSTRAP__ADMIN_PASSWORD=env:ADMIN_PASSWORD`.
The pool and the limits of each session are `KC_STORAGE__POOL__*` (`max_connections`,
`acquire_timeout_secs`, `statement_timeout_secs`, `startup_timeout_secs`, ...; see
`docs/migration/m21-ha.md`). Secrets are sealed at rest
with `KC_STORAGE__ENCRYPTION__KEY__ID=2026-10 KC_STORAGE__ENCRYPTION__KEY__FILE=/run/secrets/kek`,
a file holding `openssl rand -base64 32` (see `docs/migration/m3-crypto.md`);
`cargo run -p kc-server -- rekey [--rotate-data-keys]` seals what was stored before and moves
data keys onto a new key encryption key. The server migrates the schema at startup;
`cargo run -p kc-server -- migrate` does it alone, for instances started with
`KC_STORAGE__MIGRATIONS=verify` (rolling upgrades, see `docs/migration/m21-ha.md`).

The container image (`deploy/docker`, image `kikkuroku`), the Helm chart and systemd units are
in `deploy/` (see `deploy/README.md`).

Request rates and quotas per tenant: server defaults in `KC_LIMITS__REALM_REQUESTS__PER_SECOND`,
`..._BURST` (and `ADMIN_REQUESTS`) and `KC_LIMITS__REALMS`, `KC_LIMITS__CLIENTS`,
`KC_LIMITS__USERS`, `KC_LIMITS__EXTENSIONS`, `KC_LIMITS__EXTENSION_MODULE_BYTES`, each tenant's
own through the admin API, applied at once (see `docs/migration/m21-ha.md`).

Realm documents (see `docs/migration/m9-export-import.md`) from the command line, with the same
configuration as the server:

```sh
cargo run -p kc-server -- export --tenant system --realm master --users --file master.json
# YAML for .yaml/.yml files, or with --format yaml on standard output
cargo run -p kc-server -- export --tenant system --realm master --file master.yaml
cargo run -p kc-server -- import --tenant acme --file shop.json --strategy overwrite --dry-run
# whole tenants: without --realm a tenant document, without --tenant it creates its tenant
cargo run -p kc-server -- export --tenant acme --users --secrets --file acme.json
cargo run -p kc-server -- import --file acme.json --strategy overwrite
# their JSON Schema, for editors ("$schema" in a document) and validators; generated, not
# committed, and also served next to the OpenAPI document
cargo run -q -p kc-server -- schema > realm-document.schema.json
# at startup: <directory>/<tenant>/*.json, existing realms skipped or converged; an example
# realm to start from is deploy/import/system/example.yaml
KC_IMPORT__DIRECTORY=deploy/import KC_IMPORT__EXISTING=converge cargo run -p kc-server
```

Health and Prometheus metrics are on the management port (`KC_MANAGEMENT__BIND`, default 9000):
`curl localhost:9000/health/ready`, `curl localhost:9000/metrics`. Traces go to an OTLP/gRPC
collector with `cargo run -p kc-server --features otel` and
`KC_TELEMETRY__OTLP_ENDPOINT=http://localhost:4317`.

WebAssembly components (`docs/migration/m24-wasm-extensions.md`, WIT package in `wit/`): with
`cargo run -p kc-server --features wasm` and `KC_COMPONENTS__DIRECTORY=/etc/kc/components`, each
`<name>.wasm` there is an extension named `<name>` (or, pulled from an OCI registry by a
reference pinned by digest, each entry of `[components.install]`) that provides, under that id, the protocol
mapper, identity provider mapper, profile validator, event sink and routes
(`…/realms/{realm}/ext/<name>/…`) it implements, configured like compiled-in extensions in `[extensions.<name>]` (`KC_EXTENSIONS__<NAME>__<KEY>`,
secret settings as `env:` or `file:` references). With `KC_COMPONENTS__REALMS__ENABLED=true`
realm administrators upload and install their own through the admin API
(`…/realms/{realm}/extension-modules`, `…/realms/{realm}/extensions`). Components in Rust use
the guest crate in `sdk/rust`, with an example per extension point, and JavaScript goes through
jco (`sdk/js`); writing them: `docs/extensions.md`.

```sh
cargo test --workspace     # PostgreSQL tests start a container (Docker required)
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo deny check           # advisories, licenses, sources: docs/supply-chain.md
```

Property tests and fuzz targets: [docs/testing.md](docs/testing.md).
Dependency checks and the SBOMs: [docs/supply-chain.md](docs/supply-chain.md).
What the server keeps and how it is protected: [docs/data-protection.md](docs/data-protection.md).
Keys, secrets and their cryptoperiods: [docs/cryptography.md](docs/cryptography.md).
Every way to authenticate and what protects it: [docs/authentication.md](docs/authentication.md).
How long sessions last, how many a user holds and how they end together: [docs/sessions.md](docs/sessions.md).
What is logged and recorded, where, for whom and for how long: [docs/logging.md](docs/logging.md).
Every connection in and out, and who decides where it goes: [docs/connections.md](docs/connections.md).
What stays the same between releases: [docs/stability.md](docs/stability.md).

Ported from Keycloak, © Red Hat, Inc. and Keycloak contributors, Apache License 2.0.
