# keycloak-rs

A rewrite of [Keycloak](https://github.com/keycloak/keycloak) in Rust (tokio), multi-tenant by
design: a **tenant** owns realms and every entity carries its `tenant_id`. Keycloak's concepts,
none of its legacy. See [ROADMAP.md](ROADMAP.md) and [docs/migration](docs/migration/README.md).

```
crates/
  kc-model             entities, contexts, typed ids, validated names, realm settings
  kc-storage           storage SPI: tenant-bound transactions, repositories, conformance testkit
  kc-storage-memory    persistent-data-structure backend (tests, development)
  kc-storage-postgres  PostgreSQL backend with row-level security
  kc-cache             read-through cache decorator for any store
  kc-crypto            password/secret hashing, OTP, realm keys, JWK/JWKS, JWS
  kc-core              effective roles, realm blueprint, provisioning, password policy, user profile
  kc-oidc              OAuth 2.1 / OIDC: mappers, tokens, client auth, grants, endpoints, logout
  kc-authn             authentication flows: engine, authenticators, conditions, required actions
  kc-login             browser login: authorization request → flow → consent → code, devices
  kc-theme             login pages: renderer port, built-in localized theme (en, pl)
  kc-email             e-mail port, SMTP adapter, localized templates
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
KC_BOOTSTRAP__ADMIN_USERNAME=admin KC_BOOTSTRAP__ADMIN_PASSWORD=change-me cargo run -p kc-server
curl localhost:8080/t/system/realms/master/protocol/openid-connect/certs
```

With PostgreSQL: `KC_STORAGE__KIND=postgres KC_STORAGE__URL=postgres://kc_app:...@host/kc` (the
role must own the schema and must not be superuser or `BYPASSRLS`).

Health and Prometheus metrics are on the management port (`KC_MANAGEMENT__BIND`, default 9000):
`curl localhost:9000/health/ready`, `curl localhost:9000/metrics`. Traces go to an OTLP/gRPC
collector with `cargo run -p kc-server --features otel` and
`KC_TELEMETRY__OTLP_ENDPOINT=http://localhost:4317`.

```sh
cargo test --workspace     # PostgreSQL tests start a container (Docker required)
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

Property tests and fuzz targets: [docs/testing.md](docs/testing.md).

Ported from Keycloak, © Red Hat, Inc. and Keycloak contributors, Apache License 2.0.
