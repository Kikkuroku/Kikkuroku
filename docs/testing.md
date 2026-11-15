---
title: "Testing"
---

Besides unit tests next to the code, the storage conformance suite (`kc-storage/src/testkit`)
and the integration tests in `crates/*/tests/`, parsers and pure core logic are covered by
property tests and fuzz targets.

## Test binaries and build size

Every integration test file is a binary that links the whole crate and its dependencies, so
each crate keeps its integration tests in one binary, `crates/<crate>/tests/integration/`, with
a module per former file and the shared helpers in `common/`. Only these stay apart:

- the property tests (`tests/properties/`), run by name;
- `kc-server/tests/tracing.rs`, whose thread-local subscriber must not see concurrent tests;
- `kc-storage-postgres/tests/conformance.rs`, already one binary.

Run one module with a filter: `cargo test -p kc-server --test integration account_api::`.

Debug builds keep line tables only (`[profile.dev] debug = "line-tables-only"`, none for
dependencies), enough for backtraces with file and line. With full debug info a server test
binary took about 800 MB and a workspace test run about 55 GB of `target/`; for a debugger
session, build with `CARGO_PROFILE_DEV_DEBUG=true`.

## Long runs

Authorization codes live a minute and access tokens five, so a machine that sleeps during a run
fails the tests holding one across the sleep: the wall clock jumps on waking, and the server
rightly refuses what expired. Keep it awake for the run, e.g.
`systemd-inhibit --what=sleep:idle cargo test --workspace`; closing a laptop's lid suspends it
anyway.

## PostgreSQL

The PostgreSQL tests (`kc-storage-postgres/tests/conformance.rs`) need Docker. The test process
starts one server and gives every test a fresh database on it, owned by the non-superuser
`kc_app`; with `KC_TEST_DATABASE_URL` (a superuser URL) they use that server instead and start
nothing. Tests that pause or stop their server, and the standby test, start servers of their
own, removed when the test ends. Nothing drops a static, so the shared server stops itself after
20 minutes and Docker removes it then. Every container they start is labelled
`kikkuroku.tests`, so what a killed run left goes with
`docker rm -f -v $(docker ps -aq --filter label=kikkuroku.tests)` (`-v` takes their data
volumes along).

## API contracts

`kc-openapi`'s `testkit` feature checks answers against an OpenAPI document
(`kc_openapi::testkit::Contract`): the status must be documented for the operation, a
documented body must match its schema, an undocumented one must be empty. The admin API's and
the account API's integration tests check every answer they get; both also send every
documented operation without a token and with too few roles (`authorization_matrix`,
`account_api::access`).

## Login journeys

`crates/kc-server/tests/integration/journeys.rs` drives the login over HTTP with a browser that keeps the
cookies the server sets and answers pages through their forms, form tokens included:

- single sign-on across clients, `prompt=none`, `prompt=login` and `max_age`;
- step-up from `silver` (password) to `gold` (OTP code only), with `acr` in the ID tokens;
- consent asked once and remembered;
- required actions before the code;
- back navigation showing the current page, and restart.

`browser.rs` covers the code exchange with PKCE, origin and form token checks, locales and
devices; `logout.rs` the logout variants.

## SMTP against Mailpit

`crates/kc-email/tests/integration/mailpit.rs` sends through the SMTP adapter to a Mailpit container
(`axllent/mailpit`, pinned; Docker needed, like the PostgreSQL tests) and reads the messages
back through Mailpit's API: sender name, recipient, reply-to, envelope sender and both bodies.
A certificate authority generated per test (`rcgen`) issues the server's certificate:

- plain connections deliver the whole message;
- STARTTLS and implicit TLS with password authentication fail as `Tls`, not transient,
  without the authority, and deliver with it as a trust anchor (`test_connection` too).

## Key encryption keys against OpenBao

`crates/kc-server/tests/integration/key_encryption.rs` starts OpenBao in development mode per
test (`openbao/openbao`, pinned, labelled `kikkuroku.tests`) with a Transit key and a policy
allowing only its `encrypt` and `decrypt`:

- a token from a file wraps data keys as the engine's ciphertext, bound to their context, and
  older versions of the key still unwrap after it is rotated;
- logins with a JWT (an ES256 key the `jwt` auth method trusts), over TLS with the
  development CA as `ca_file`, are repeated once when the tokens are revoked;
- a refused token is an encryption error, a server that is not there is unavailability.

## SAML against SimpleSAMLphp

`crates/kc-server/tests/integration/saml_interop.rs` starts SimpleSAMLphp
(`kenchan0130/simplesamlphp`, pinned, labelled `kikkuroku.tests`) per test, as identity provider
of one realm and service provider of another, and drives both through the browser's side of
the bindings (m19-saml.md, interoperability).

## Property tests

[`proptest`](https://docs.rs/proptest) is a workspace dev-dependency. Each crate keeps its
properties in one integration test binary, `crates/<crate>/tests/properties/`, with a module per
subject:

| Crate | Properties |
|-------|------------|
| `kc-model` | every validated name type: `parse(display(x)) == x`, serde round trip, parsing is idempotent and ignores surrounding whitespace (and ASCII case where names are lower-cased), no panics on arbitrary strings, length bounds; `WebOrigin` is canonical; a `ResourceIndicator` is an absolute URI without a fragment; `ClaimPath` round trips with escapes, splits on unescaped dots, substitutes in every segment; duration constructors compose; the seconds/milliseconds serde helpers round trip (truncating, saturating) |
| `kc-crypto` | base64url/base64/base32 round trips (base32 as typed: lower case, spaces, padding), decoding is canonical; `UnverifiedJws::parse` never panics, accepts exactly the well-formed headers, rejects other part counts; signatures verify, tampered payloads and foreign keys do not; JWK thumbprints ignore member order and optional members; TOTP/HOTP accept exactly the (unused) codes of their window and move the counter past the accepted one |
| `kc-oidc` | `Params::parse` against a model (empty = absent, the earliest repetition is reported), order independence, serialized parameters read back with every repeated value; `ScopeRequest::parse` ignores whitespace, order and repetition; narrowing a grant; `ClientCredentials::extract` is consistent on arbitrary headers and forms, rejects several methods, round trips Basic credentials; `with_claim` reads back, keeps siblings, replaces single values, merges multivalued ones once and idempotently; `coerce` / `claim_value` laws; `validate` trusts only the exact registered redirect URI (other paths, queries, fragments, case, scheme, hosts and ports are shown, never redirected to), keeps `state`, `nonce` and `login_hint` as sent, and sends every later error to the registered redirect URI |
| `kc-server` | locale negotiation (unit test in `routes/locale.rs`): the first supported language of the preferred locales, then of `Accept-Language` (regions and weights ignored), else the realm's default |
| `kc-core` | `record_failure`: a failure always counts, counters never decrease without a reset, locks never end before `now`, permanent lockouts hold until a reset, arbitrary (also absurd) policies never panic; `password_violations`: no rules no violations, violations name their bound, more rules never remove violations, identities are found in any case, rule order |

```sh
cargo test -p kc-oidc --test properties
PROPTEST_CASES=5000 cargo test -p kc-crypto --test properties   # more cases than the default 256
```

A failing property prints its minimal input and stores the seed in a `proptest-regressions/`
file next to the tests. Fix the bug together with a named regression unit test in the module
that had the bug; that test, not the seed file, is what gets committed.

## Fuzzing

`fuzz/` is a [`cargo-fuzz`](https://rust-fuzz.github.io/book/cargo-fuzz.html) crate with its own
workspace and lockfile, excluded from the main workspace. Harnesses are plain functions in
`fuzz/src/`; the binaries in `fuzz/fuzz_targets/` only hand libFuzzer's input to them. Each
harness panics only when an oracle is violated:

| Target | Input | Oracle |
|--------|-------|--------|
| `jws` | compact JWS text | the base64/base32 decoders and `UnverifiedJws::parse` do not panic; no key (HMAC, Ed25519, P-256, nor their JWKs) verifies the input |
| `form` | `Authorization` header, `\n`, form body | `Params::parse` accepts exactly the forms without repeated non-empty parameters other than the repeatable `audience` and `resource`, and keeps every value in order; `ClientCredentials::extract` never contradicts a posted `client_id` |
| `claim_path` | claim path text | valid paths survive display and serde and address the value written to them |
| `token` | arbitrary bytes | rejected as access, ID and refresh token, and by the authorization code and refresh token grants of a provisioned in-memory realm |
| `webauthn` | CBOR bytes (seeds: the WebAuthn specification's attestation objects) | `CoseKey::parse` and registration do not panic and a registered key parses again; read as authenticator data and signature, no assertion verifies |
| `realm_document` | realm document JSON | documents survive serde and plan the same way twice; once imported into a provisioned in-memory realm with `overwrite` and pruning, importing them again creates, changes and deletes nothing |
| `realm_document_yaml` | realm document YAML | parsing never panics (the parser's budgets bound aliases and nesting); a parsed document reads back the same from its YAML and its JSON |
| `authorization_request` | authorization request query | for a public client, a request passes only with a registered redirect URI, `response_type=code`, an `S256` challenge, `prompt=none` alone, no request object and only allowed resources; errors that go back to the client go to a registered redirect URI |
| `cookies` | `Cookie` header | single sign-on cookies, steps and locales read back the same from their text; nothing panics |
| `xml` | XML (seeds: signed and encrypted SAML documents) | a parsed document canonicalizes to a document that parses and canonicalizes to the same text; no element verifies or decrypts with keys nothing was signed or encrypted for |
| `saml_binding` | HTTP-Redirect query or HTTP-POST message field (seeds: authentication and logout requests, a response) | reading requests does not panic; nothing verifies with a key it was not signed with, asserts a user for a provider signing with such a key (an RSA key of ours decrypting encrypted assertions), or passes as that provider's logout request |
| `saml_metadata` | service provider metadata | metadata the import takes gives an assertion consumer and certificates that parse |
| `component_schema` | a settings schema a component declares | parsing and checks never panic; errors of checks name no value of the settings; secret settings are among the properties; matching keys to properties loosely keeps every setting |
| `component_calls` | JSON naming what the `echo` component (`crates/kc-wasm/tests/guests/echo`) answers at every extension point | the host takes exactly the valid answers, as answered: claims that are an object, e-mail addresses, statuses in 100-599, at most 64 headers, bodies within the limit; a request to a host the component declared that is not public never leaves the host |
| `component_load` | a component (seeds: `echo` and `mismatched`) | loading fails, or gives a component that implements exactly the points it declared, at least one; `describe` runs under the engine's limits |

Seeds live in `fuzz/seeds/<target>/` and are committed; the working corpus (`fuzz/corpus/`),
crashes (`fuzz/artifacts/`) and coverage are git-ignored.

Fuzzing needs a nightly toolchain and `cargo install cargo-fuzz`:

```sh
cargo +nightly fuzz list
cargo +nightly fuzz run form fuzz/corpus/form fuzz/seeds/form -- -max_total_time=300
cargo +nightly fuzz run form fuzz/artifacts/form/crash-<hash>   # reproduce a crash
cargo +nightly fuzz tmin form fuzz/artifacts/form/crash-<hash>  # minimize it
cargo +nightly fuzz coverage form fuzz/corpus/form
```

On stable the harnesses still build and run, without coverage guidance:

```sh
cargo test --manifest-path fuzz/Cargo.toml        # seeds, mutated seeds and random input
cargo clippy --manifest-path fuzz/Cargo.toml --all-targets -- -D warnings
```

The component targets share one engine with a single instance slot. `component_load` compiles
every input, so its stable run takes 16 cases. Its seeds link to the test fixtures, which
`crates/kc-wasm/tests/guests/build.sh` rebuilds.

A new parser gets a target: a harness function in `fuzz/src/`, a binary in
`fuzz/fuzz_targets/` with its `[[bin]]` entry, seeds in `fuzz/seeds/<target>/`, and an entry in
`fuzz/tests/targets.rs`.
