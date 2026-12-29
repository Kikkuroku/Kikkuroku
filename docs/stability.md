---
title: "Stability policy"
---

What stays the same between releases of Kikkuroku, what may change, and how changes are made.
It covers the surfaces operators, applications and extension authors build on; everything else
is internal and changes freely.

## Versions

Releases are numbered `MAJOR.MINOR.PATCH` (semver). The server and its crates share one
version; the WIT package `kikkuroku:extension` and the Helm chart have versions of their own.

- **From 1.0:** patch releases fix bugs and never break a surface below; minor releases add to
  them; only major releases break them, each breaking change listed in the changelog with what
  to do about it.
- **Before 1.0** (now): a minor release (`0.x` to `0.y`) may break a surface, with the same
  changelog entry and migration note; patch releases (`0.x.y`) never do.
- **Security fixes** may break behaviour in any release when keeping it would keep a
  vulnerability, e.g. refusing input that was accepted. The changelog says so.

A *breaking change* is one after which something that worked against the surface stops
working without being changed itself. Deprecated parts of the server's own surfaces are marked
(the changelog, `deprecated: true` in the OpenAPI document, a warning in the log) for at least
one minor release before a release that may break them removes them. Keycloak's deprecated and
legacy features are not ported at all (ROADMAP, P2), so none are carried here.

## Surfaces

| Surface | The contract | Breaking |
|---|---|---|
| Protocol endpoints: OIDC, OAuth 2.0, SAML 2.0, discovery and JWKS | the standards and profiles the migration notes name (`docs/migration`, `docs/migrating-applications.md`) | departing from a standard, except to close a vulnerability; changes toward a standard or a security BCP (e.g. RFC 9700) are fixes |
| Admin API `/admin/v1`, account API `/account/v1` | the OpenAPI documents (`GET /admin/v1/openapi.json`, `GET /account/v1/openapi.json`, `kc-server openapi`, and with every release), which the tests check every documented answer against | removing or renaming an operation, member or value; a new required request member; changing a member's type or meaning; refusing a request that was valid |
| Realm, tenant and user documents (`kc-server export`/`import`, `…/document`) | the document version (`"version": 1`) and its JSON Schema (`kc-server schema`) | a document of a version the server took before that it refuses or reads differently |
| Configuration: settings (TOML, `KC_` variables), CLI commands and flags | `ServerConfig` and `kc-server --help`, with defaults as documented | removing or renaming a setting, command or flag; changing a default in a way that changes behaviour without being asked, other than toward a safer one |
| Event payloads (webhooks, components' event sinks) | the payload version (`"version": 1`) | removing or renaming a member, or changing its meaning, within a version |
| Metrics and logs | the metric names and labels of `docs/migration/m10-observability.md`; the structured fields of log lines | renaming or removing a metric or label; log messages themselves are not a surface |
| Extension WIT package `kikkuroku:extension` | `wit/extension.wit` | see below |
| Helm chart | `values.yaml` and `values.schema.json` | removing or renaming a value, or changing what it does |
| Themes | the template names, the model templates read (`page`, `links`, `msg`, …) and the message keys of the built-in theme | removing or renaming a template, a member of the model or a message key |

Not surfaces: the Rust crates' APIs for compiled-in extensions before 1.0 (a binary embedding
extensions is built against one release), the database schema (below), the HTTP answers' error
texts and the order of members, the layout of the built-in theme's markup and styles, and
anything a document marks as internal.

### What may always be added

Applications and tools must accept what a release may add without notice:

- new operations, new optional request members, new members in answers and documents' exports,
  new values of enumerations in answers (an unknown value must not stop a client), new error
  codes under the documented HTTP statuses;
- new settings with defaults that keep the behaviour, new CLI commands and flags;
- new members in event payloads, new metrics and labels with a bounded set of values;
- new extension points (new WIT interfaces and worlds), new optional Helm values, new
  templates and model members, new message keys.

Requests stay strict: documents and the admin API's request bodies refuse unknown members, so
a document written by a newer release may be refused by an older one. Documents are forward
compatible only in the other direction: a release imports every document version it documents,
older ones included.

## Stored data and upgrades

The database schema is internal, but upgrades are not:

- **Rolling upgrades** between a release and the next run both at once against one database:
  migrations expand the schema (tables, nullable columns, columns with defaults, indexes) and
  contract only what the previous release no longer uses, a release later
  (`docs/migration/m21-ha.md`, enforced by `tests/migrations/policy.rs`). Stored JSON follows
  the same rule: a release reads what the previous one wrote.
- **Skipping releases** is supported within a major version by applying the migrations of
  every release in between, which `kc-server migrate` does; a rolling upgrade across more than
  one release is not.
- **Downgrades** are not supported once a newer release migrated the database: restore the
  backup taken before the upgrade. The previous release keeps working on the expanded schema
  while the upgrade rolls out, so an upgrade can be rolled back before its contracting release.
- **Secrets at rest** stay readable: sealed values, wrapped data keys and the key sources'
  stored forms (Transit, AWS KMS, Google Cloud KMS, Azure Key Vault) keep their formats, or a
  release reads both the old and the new one and `kc-server rekey` rewrites them.

## Extensions

- **The WIT package** follows semver of its own (`@0.1.0` now). Until 1.0 a minor version may
  change interfaces; a component built against another minor version is refused when it loads,
  with an error naming the mismatch, and has to be rebuilt (the SDKs' versions follow the
  package's). From 1.0, a server takes components of every minor version of its major.
- **Compiled-in extensions** (`kc_server::cli::main(&[...])`) are built against one release
  and are not covered before 1.0.
- **Component settings** (installation and usage schemas) are the component's own contract.

## The Keycloak compatibility profile

The optional compatibility profile (M23) tracks Keycloak 26.x at the edges it covers
(`docs/migration/m23-keycloak-compat.md`). It follows this policy as a surface of its own, but
its contract is "as Keycloak does" for what it lists: when Keycloak changes, the profile may
follow in a minor release.

## Platforms

- Rust: building `kc-server` needs 1.94 (set by `sqlx`), and 1.97 with the `wasm` feature (set by
  `wasmtime`); raising it is not a breaking change before 1.0, and from 1.0 happens in minor
  releases only.
- PostgreSQL: the tests run against PostgreSQL 17; other versions are not checked yet.
- Kubernetes: the Helm chart's `kubeVersion` (1.29 and later); images for `linux/amd64` and
  `linux/arm64` (`deploy/docker`).

## Not decided yet

- When 1.0 is, and how long a major version gets security fixes after the next one.
- Whether unknown configuration settings, now ignored, should stop the server as unknown
  members of documents do.
