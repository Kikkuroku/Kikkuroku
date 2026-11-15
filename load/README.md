# Load tests

Goose scenarios against a release build of `kc-server` on PostgreSQL, and against Keycloak for
comparison. Its own workspace, so the server's lock file stays free of the load generator.

```sh
cargo build --release -p kc-server --target-dir target/parent    # the server under test
cargo build --release --manifest-path load/Cargo.toml             # kc-load and kc-load-seed

KC_STORAGE__URL=postgres://kc_app:...@localhost/kc_load \
KC_LOAD_TENANTS=40 KC_LOAD_USERS=25 \
  load/run.sh load/reports/small --users 50 --increase-rate 10 --run-time 2m
```

`run.sh` seeds the database (`kc-load-seed` writes the tenants' realm documents,
`kc-server import` loads them), starts the server and runs `kc-load` with the remaining goose
options. The report directory gets `summary.json`, `requests.csv`, goose's `report.html` and
the server's log.

| Variable | Default | Meaning |
|----------|---------|---------|
| `KC_LOAD_TENANTS` | 20 | tenants to seed and spread the users over |
| `KC_LOAD_USERS` | 50 | users per tenant |
| `KC_LOAD_P95_MS` | 250 | the most a request's p95 may reach |
| `KC_LOAD_ERROR_RATE` | 0.01 | the most failures a request may have, as a ratio |
| `KC_LOAD_RESULTS` | - | directory for `summary.json` and `requests.csv` |
| `KC_SERVER` | `target/parent/release/kc-server` | the server binary |
| `KC_LOAD_PORT`, `KC_LOAD_MANAGEMENT_PORT` | 18080, 19000 | ports the server binds |

## Against Keycloak

`keycloak.sh` runs the same scenarios against Keycloak for comparison: `kc-load-seed` writes one
realm per tenant of the mix (named after the tenant, with the same clients, service accounts and
users), Keycloak starts in a container with `--import-realm` on the database you name, warms its
JIT up for `KC_LOAD_WARMUP` (default 60s) and the test runs with `KC_LOAD_SERVER=keycloak`.

```sh
KC_LOAD_KEYCLOAK_DB=jdbc:postgresql://localhost:5432/keycloak \
KC_LOAD_KEYCLOAK_DB_USER=keycloak KC_LOAD_KEYCLOAK_DB_PASSWORD=... \
KC_LOAD_TENANTS=40 KC_LOAD_USERS=25 \
  load/keycloak.sh load/reports/keycloak-small --users 50 --increase-rate 10 --run-time 2m
```

| Variable | Default | Meaning |
|----------|---------|---------|
| `KC_LOAD_SERVER` | `kikkuroku` | the server `kc-load-seed` and `kc-load` work with: `kikkuroku` or `keycloak` |
| `KC_LOAD_KEYCLOAK_IMAGE` | `quay.io/keycloak/keycloak:26.8.2` | the Keycloak image |
| `KC_LOAD_KEYCLOAK_CONTAINER` | `kc-load-keycloak` | the container's name |
| `KC_LOAD_KEYCLOAK_DB`, `_USER`, `_PASSWORD` | - | Keycloak's database (JDBC URL) |
| `KC_LOAD_PORT`, `KC_LOAD_MANAGEMENT_PORT` | 18180, 19180 | ports Keycloak binds on 127.0.0.1 |

What differs between the two: keycloak-rs signs users in through its headless login API,
Keycloak through the login form of its browser flow (the page, then the credentials posted with
the login session's cookies; the code comes from the redirect). The load test client keeps no
cookies, so every Keycloak login presents its credentials instead of reusing the SSO session.
User searches ask Keycloak for an infix match (`*user-00001*`), as keycloak-rs matches.

`kc-load` exits with 1 and names the requests when a threshold is broken. `--scenarios` runs a
subset by goose's machine names: `clientcredentials`, `introspection`, `login`, `refresh`,
`adminsearch`, `umadecision`. Seed and run with the same `KC_LOAD_TENANTS` and `KC_LOAD_USERS`.
