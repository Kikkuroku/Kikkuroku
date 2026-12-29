# keycloak-rs

Rust rewrite of Keycloak on tokio. Plan: `ROADMAP.md` (keep checkboxes current). Differences
to Keycloak per stage: `docs/migration/` (update it with every stage).

## Invariants

- Every entity carries `tenant_id` (realm-scoped: also `realm_id`) and is built from a
  `TenantContext`/`RealmContext`. New aggregates implement `TenantScoped`/`RealmScoped`
  (`impl_realm_scoped!`).
- Storage only through `Store::begin(tenant)` → `TenantTransaction`; tenant management only via
  `SystemTransaction`.
- The storage contract lives in the trait docs of `kc-storage/src/repository` and in
  `kc-storage/src/testkit`. Changing it = docs + testkit + every backend.
- No backward compatibility with Keycloak, no deprecated/legacy features, no GUI. The only
  exception is the optional compatibility profile (M23) at the edges; the core never bends to it.

## Style (mandatory)

- Functional: immutable values, `with_*` builders and struct update syntax instead of mutation,
  iterator chains, `Option`/`Result` combinators and `?`, pure functions (ids and time passed
  in), side effects at the edges.
- Abstractions on traits: behaviour behind small traits (one implementation per strategy or
  variant, registries of `dyn Trait` for extension points, traits as ports for I/O such as
  key sources or remote JWKS) instead of large functions matching on everything.
- No inline string literals, magic numbers or separators: protocol vocabulary (parameter and
  claim names, storage key prefixes, session notes), limits and separators are named
  constants or enums in dedicated modules (e.g. `kc-oidc/src/vocabulary.rs`).
- SQL is built with `sea-query` (tables and columns as `#[derive(Iden)]` enums) and run through
  `sea-query-sqlx`; hand-written SQL only in migrations.
- Types over flags and sentinels; validated newtypes; opaque error types with `kind()`.
- No panics outside tests: fallible steps return errors. The workspace lints deny `unwrap`,
  `expect`, `panic!`, `unreachable!`, indexing, string slicing and arithmetic that can overflow;
  names spelled out in the code use `from_builtin`, instants (`kc_model::Timestamp`) move with
  `saturating_add` and differ by `signed_duration_since`, counters saturate, parsed numbers use
  `checked_*`, slices split with `split_at_checked`, blocking work that panicked becomes an error.
- Non-blocking I/O only: everything that touches the network, disk or database is async on
  tokio; CPU-heavy work (Argon2, key generation) runs in `spawn_blocking`; logs go through a
  non-blocking writer. No `std::sync::Mutex` held across work, no blocking calls in async code.
- Small modules; Rust API guidelines; default rustfmt; `clippy::pedantic` clean, using
  `#[expect(lint, reason = "...")]` when a lint must be silenced.
- **Comments:** doc comments only for contracts or genuinely non-obvious behaviour. Keycloak
  mapping, rationale and migration notes go to `docs/migration/*.md`, not into code.

## Porting

Reference: Keycloak `26.8.2`. Clone outside the crates (git-ignored):
`git clone --depth 1 --branch 26.8.2 https://github.com/keycloak/keycloak.git .reference/keycloak`
Models: `server-spi/.../models/`, JPA: `model/jpa/.../entities/`, defaults: `RealmManager`,
`DefaultAuthenticationFlows`, `DefaultRequiredActions`, `OIDCLoginProtocolFactory`.

## Commands

```sh
cargo test --workspace            # Postgres tests need Docker (testcontainers)
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo deny check                  # advisories, licenses, sources: docs/supply-chain.md
cargo fmt --all
cd site && npm ci && npm run build   # documentation site over docs/: site/README.md
```
