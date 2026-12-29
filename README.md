<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="site/src/assets/brand/mark-dark.svg">
    <img src="site/src/assets/brand/mark-light.svg" alt="" width="88">
  </picture>
</p>

<h1 align="center">Kikkuroku</h1>

<p align="center">
  Identity and access management in Rust: Keycloak's concepts, none of its legacy, tenants on top.
</p>

Kikkuroku signs users in for your applications and gives them tokens that say who they are and
what they may do. It speaks OpenID Connect, OAuth 2.1 and SAML 2.0, and it is a rewrite of
[Keycloak](https://github.com/keycloak/keycloak) on tokio: realms, clients, roles, flows and
identity providers work as you know them, the deprecated parts are gone, and a **tenant** sits
above realms so one installation serves many customers, each isolated down to the database rows.

## What it does

| | |
|---|---|
| **Protocols** | OpenID Connect and OAuth 2.1 with PKCE, PAR, JAR, JARM, DPoP and mTLS-bound tokens; device grant, CIBA, token exchange, JWT bearer assertions, resource indicators; SAML 2.0 identity provider; dynamic client registration, client policies, FAPI 2.0 |
| **Signing in** | Login flows with passwords, one-time codes, passkeys and WebAuthn, recovery codes and step-up; registration, e-mail verification, password reset, required actions; login pages themed per realm and per organization, in the users' languages |
| **Users from elsewhere** | Brokering through OpenID Connect, OAuth 2.0 and SAML providers; LDAP and Active Directory federation |
| **Tenants and organizations** | Tenants above realms, PostgreSQL row-level security per tenant, request rates and quotas per tenant; organizations inside a realm for B2B |
| **APIs** | The admin API `/admin/v1` and the account API `/account/v1`, both described by OpenAPI 3.1; realm and tenant documents to export, import and keep in git |
| **Extensions** | WebAssembly components written in Rust, JavaScript, Scala or any language with component tooling, run sandboxed with memory, time and network limits |
| **Operations** | Stateless instances behind a load balancer, rolling upgrades, Prometheus metrics, OpenTelemetry traces, secrets sealed at rest with key files, Vault or OpenBao, AWS, Google Cloud or Azure key services; a container image, a Helm chart and systemd units |
| **Coming from Keycloak** | An optional compatibility profile: Keycloak's admin REST API for existing tools, import of Keycloak realm exports, Keycloak-shaped tokens per client |

## Status

Kikkuroku is at **0.x**: the features above work and are tested, but a minor release may still
change a surface (each such change is in the [changelog](CHANGELOG.md) with what to do), and no external
security review has been done yet. What stays stable and when: [docs/stability.md](docs/stability.md).

## Try it

From a checkout, with Rust 1.94 or later and the in-memory storage:

```sh
git clone https://github.com/Kikkuroku/Kikkuroku.git && cd Kikkuroku

KC_BOOTSTRAP__ADMIN_USERNAME=admin KC_BOOTSTRAP__ADMIN_PASSWORD=change-me \
KC_BOOTSTRAP__ADMIN_CLIENT__CLIENT_ID=automation \
KC_BOOTSTRAP__ADMIN_CLIENT__SECRET=change-me-to-32-or-more-characters \
  cargo run -p kc-server
```

The server listens on port 8080 (health and metrics on 9000, on loopback unless `management.bind` says otherwise) with the `system` tenant and its
`master` realm. Get a token for the automation client and call the admin API:

```sh
TOKEN=$(curl -s localhost:8080/t/system/realms/master/protocol/openid-connect/token \
  -d grant_type=client_credentials -d client_id=automation \
  -d client_secret=change-me-to-32-or-more-characters | jq -r .access_token)

curl -s -H "Authorization: Bearer $TOKEN" localhost:8080/t/system/admin/v1/realms/master | jq .
curl -s localhost:8080/t/system/realms/master/.well-known/openid-configuration | jq .issuer
```

People sign in as `admin` through the device grant of the built-in `admin-cli` client:
`curl localhost:8080/t/system/realms/master/protocol/openid-connect/auth/device -d client_id=admin-cli`,
open `verification_uri_complete` and poll the token endpoint with
`grant_type=urn:ietf:params:oauth:grant-type:device_code`.

For a real installation, use PostgreSQL (`KC_STORAGE__KIND=postgres`,
`KC_STORAGE__URL=postgres://...`) and one of the deployments in [deploy/](deploy/README.md): the
container image, the Helm chart or systemd units; binaries are attached to each
[release](https://github.com/Kikkuroku/Kikkuroku/releases). Every setting, with its default:
`cargo run -q -p kc-server -- config-schema`, or the configuration guide below.

## Documentation

Read it at **[kikkuroku.github.io/Kikkuroku](https://kikkuroku.github.io/Kikkuroku/)**: the guides
with diagrams of every flow, and the [API reference](https://kikkuroku.github.io/Kikkuroku/api/) of
the crates. The guides live in [docs/](docs/); to render them locally:
`cd site && npm ci && npm run dev` (see [site/README.md](site/README.md)).

| Start with | |
|---|---|
| [Overview](docs/start/overview.mdx) and [concepts](docs/start/concepts.mdx) | what an installation looks like; tenants, realms, clients, flows |
| [Configuration](docs/start/configuration.mdx) and [build features](docs/start/features.md) | every way to configure a server, and what each Cargo feature adds |
| [How a login works](docs/how-it-works/browser-login.mdx) and [where data lives](docs/how-it-works/data-and-caching.mdx) | every step of a browser login, and what is cached where |
| [Login pages](docs/customize/login-pages.mdx) and [extensions](docs/customize/extensions.mdx) | themes, texts and your own code in WebAssembly |
| [Migrating applications](docs/migrating-applications.md) and [differences to Keycloak](docs/migration/README.md) | moving from Keycloak, stage by stage |

Operating it: [authentication](docs/authentication.md), [sessions](docs/sessions.md),
[connections](docs/connections.md), [cryptography](docs/cryptography.md),
[data protection](docs/data-protection.md), [logging](docs/logging.md).

## Command line

`kc-server` runs the server (`serve`, the default); the other commands use the same
configuration:

| Command | |
|---|---|
| `migrate` | apply the schema migrations alone, for instances started with `storage.migrations = "verify"` |
| `export`, `import` | realm and tenant documents in JSON or YAML, with `--dry-run` and import strategies |
| `schema`, `config-schema` | the JSON Schema of the documents, and of the configuration |
| `openapi` | the OpenAPI document of the admin or the account API |
| `rekey` | seal secrets stored in the open and move data keys onto a new key encryption key |
| `theme` | list the built-in theme's files, or copy some into the operator's theme directory to change them |

## Repository

| Path | |
|---|---|
| `crates/` | the server, one crate per concern: `kc-model` (domain), `kc-storage` (storage contract) with `-memory` and `-postgres`, `kc-oidc`, `kc-saml`, `kc-login`, `kc-authn`, `kc-broker`, `kc-admin-api`, `kc-wasm`, `kc-server` and more |
| `wit/`, `sdk/` | the extension interfaces, and the SDKs and examples for Rust, JavaScript and Scala |
| `deploy/` | the container image, the Helm chart, systemd units |
| `docs/`, `site/` | the guides, and the documentation site built from them |
| `fuzz/`, `load/` | fuzz targets, and load tests against Kikkuroku and Keycloak |
| `scripts/` | the release script: [docs/releasing.md](docs/releasing.md) |
| [ROADMAP.md](ROADMAP.md) | what is done and what comes next, milestone by milestone |
| [CHANGELOG.md](CHANGELOG.md) | what changed in each release |

## Development

```sh
cargo test --workspace     # the PostgreSQL tests start a container (Docker required)
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo deny check           # advisories, licenses, sources
cargo fmt --all
```

How the tests are organized, property tests and fuzzing: [docs/testing.md](docs/testing.md).

## License

[Apache License 2.0](LICENSE). Kikkuroku is ported from Keycloak, © Red Hat, Inc. and the
Keycloak contributors, also under the Apache License 2.0 (see [NOTICE](NOTICE)). It is not
affiliated with or endorsed by the Keycloak project or Red Hat.
