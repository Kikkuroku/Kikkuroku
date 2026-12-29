# Deploying kikkuroku

Instances are stateless and share one PostgreSQL database; run as many as the load needs behind
a load balancer. Design and the differences to Keycloak: `docs/migration/m21-ha.md`.

## Image

Each release publishes the image `ghcr.io/kikkuroku/kikkuroku:VERSION` for `linux/amd64` and
`linux/arm64` with an SBOM and provenance, the chart at `oci://ghcr.io/kikkuroku/charts/kikkuroku`,
and the static binaries on the GitHub release (`docs/releasing.md`). To build an image of your
own, from the repository root:

```sh
docker buildx build --file deploy/docker/Dockerfile \
  --platform linux/amd64,linux/arm64 --sbom=true --provenance=mode=max \
  --build-arg VERSION=0.1.1 --build-arg REVISION="$(git rev-parse HEAD)" \
  --tag registry.example.com/kikkuroku:0.1.1 --push .
```

Attestations (`--sbom`, `--provenance`) need a BuildKit builder that supports them, e.g.
`docker buildx create --use --driver docker-container`. The image has the features `postgres`
and `wasm`; `--build-arg FEATURES="postgres wasm otel"` selects others (`otel`,
`keycloak-compat`).

WebAssembly components (`docs/migration/m24-wasm-extensions.md`) go into an image built from
this one, or a mounted volume (a ConfigMap holds at most 1 MiB):

```dockerfile
FROM ghcr.io/kikkuroku/kikkuroku:0.1.1
COPY --chown=65532:65532 components/*.wasm /components/
ENV KC_COMPONENTS__DIRECTORY=/components
```

Each `<name>.wasm` is configured in `[extensions.<name>]` or with
`KC_EXTENSIONS__<NAME>__<KEY>` variables, `_` standing for the `-` variables cannot spell
(`KC_EXTENSIONS__TEST_MAPPER__PREFIX` for `test-mapper.wasm`); keys match the component's
settings ignoring case, `_` and `-` (`API_KEY` sets `apiKey`), secret settings as `env:` or `file:` references, e.g. to a
mounted secret.
Components that send HTTP (event sinks) reach only the hosts they declare, over `https`, at
public addresses; `components.private_networks = true` lets them call services of your own
network, and `KC_COMPONENTS__ALLOW_HTTP=true` plain `http` for development.
Identity providers, clients' URLs, SMTP and LDAP servers that realms configure are reached at
public addresses only; list the networks of those inside yours in `outbound.allowed_networks`
(`KC_OUTBOUND__ALLOWED_NETWORKS='["10.20.0.0/16"]'`), e.g. a directory or a mail relay on the
cluster's network.
`KC_COMPONENTS__REALMS__ENABLED=true` lets realm administrators upload and install components
through the admin API, within the `components.realms` limits; theirs never reach private
networks.

- `kc-server` as a static binary on `gcr.io/distroless/static-debian13:nonroot`: no libc, no
  shell, user 65532.
- Ports 8080 (public) and 9000 (management: `/health/live`, `/health/started`,
  `/health/ready`, `/health`, `/metrics`). The image sets `KC_MANAGEMENT__BIND=0.0.0.0:9000`
  (the binary's own default is loopback): publish 9000 only to what probes and scrapes it,
  and set `KC_MANAGEMENT__METRICS_TOKEN` when others share that network. The probes read the report of a background monitor
  (`health.interval_secs`) and never reach the database; `/health/live` fails only when that
  monitor stalls, `/health/ready` when this instance cannot serve (storage, draining, clock
  skew), not when one tenant has a problem. See `docs/migration/m21-ha.md` "Health and probes".
- Command: `serve` by default; `migrate`, `import`, `export`, `rekey`, `schema`, `config-schema`,
  `openapi` as arguments.
- Runs with a read-only root file system and no capabilities.

## The database

A database owned by a role that is neither superuser nor `BYPASSRLS`:

```sql
CREATE ROLE kikkuroku LOGIN PASSWORD '...';
CREATE DATABASE kikkuroku OWNER kikkuroku;
```

PostgreSQL applies no row-level security to a superuser or a `BYPASSRLS` role, so the server
refuses to start as one. `storage.privileged_role = "warn"` lets it start with a warning; that
is for development only, never for a database tenants share.

Each instance opens up to `storage.pool.max_connections` (40) connections plus one to listen for
cache invalidations: keep replicas × (`max_connections` + 1) below the database's
`max_connections` (the Helm chart sizes the pool from `database.maxConnections`). Behind
PgBouncer use session pooling; `LISTEN` does not work in transaction mode.

Point `storage.url` at the address your failover manager moves to the primary (HAProxy or a DNS
name under Patroni, CloudNativePG's `-rw` service, the writer endpoint of Aurora or RDS), never
at a replica: connections that reach a standby are refused, and the instance stays unready until
the address leads to the primary. With a synchronous standby, keep
`storage.pool.statement_timeout_secs` (60) above the time the failover manager needs to demote
an isolated primary. Several sites: `docs/migration/m21-ha.md`, "Several sites".

## Kubernetes (Helm)

`helm/kikkuroku` installs the server (Deployment, services for the public and the management
port, PodDisruptionBudget, autoscaler from 3 to 8 replicas, the configuration as a ConfigMap) and
a migrate Job per release; Ingress, Gateway API `HTTPRoute`, `ServiceMonitor` and
`NetworkPolicy` are optional. `values.yaml` documents every value; `values.schema.json` rejects
unknown keys and wrong types.

1. Create the secret (or let the chart create it from `secret.*` values, which then sit in the
   release's history):

   ```sh
   kubectl -n identity create secret generic kikkuroku \
     --from-literal=database-url='postgres://kikkuroku:...@postgres:5432/kikkuroku' \
     --from-literal=key-encryption-key="$(openssl rand -base64 32)" \
     --from-literal=admin-password='...'
   ```

   Keep a copy of the key encryption key: without it the stored secrets are lost.
   `admin-password` is needed on the first start only: the administrator it creates has to
   choose another password at the first login, and once the installation has an administrator
   the key creates nothing (the server warns while it is still there). Remove it afterwards:
   `kubectl -n identity patch secret kikkuroku --type=json -p='[{"op":"remove","path":"/data/admin-password"}]'`.
2. Write your values, the server's settings under `config` (any setting of the server's
   configuration file):

   ```yaml
   secret:
     existingSecret: kikkuroku
   encryption:
     keyId: "2026-10"
   config:
     http:
       public_url: https://id.example.com
       proxies:
         # Their X-Forwarded-For and X-Forwarded-Proto are believed: realms refuse plain HTTP
         # from external clients, so the proxy must forward the scheme it was reached with.
         trusted: ["10.0.0.0/8"]
   ingress:
     enabled: true
     className: nginx
     hosts:
       - host: id.example.com
   ```
   The image is `ghcr.io/kikkuroku/kikkuroku` at the chart's `appVersion`; `image.repository`,
   `image.tag` or `image.digest` point elsewhere, e.g. at a mirror.
3. `helm upgrade --install kikkuroku oci://ghcr.io/kikkuroku/charts/kikkuroku --version 0.1.1
   -n identity -f values.yaml` (or `deploy/helm/kikkuroku` from a checkout), the same for every
   release. The release's migrate Job (named after its contents, so Argo CD and Flux
   apply it as they render it) migrates the database while the new pods wait for it; the
   Deployment then replaces the pods one at a time, and the previous release serves until the
   new pods are ready. `helm test kikkuroku -n identity` asks a pod for readiness.

## VMs (systemd)

1. Install `kc-server` to `/usr/local/bin`: the binary is static and runs on any Linux of its
   architecture, from the release's `kc-server-VERSION-linux-ARCH.tar.gz` (checked against its
   `SHA256SUMS`) or from the image (`docker create --name kc ghcr.io/kikkuroku/kikkuroku:0.1.1 &&
   docker cp kc:/usr/local/bin/kc-server . && docker rm kc`); then `systemd/kikkuroku.toml` to
   `/etc/kikkuroku/` (with your `public_url` and load balancers), and the units to
   `/etc/systemd/system/`.
2. Put the secrets into `/etc/kikkuroku/credentials/` (owned by root, mode 0600):
   `database-url` and `key-encryption-key` (`openssl rand -base64 32`).
3. For the first start, write the bootstrap admin into `/etc/kikkuroku/bootstrap.env` (owned by
   root, mode 0600): `KC_BOOTSTRAP__ADMIN_USERNAME=admin` and `KC_BOOTSTRAP__ADMIN_PASSWORD=...`;
   remove the file once the admin signed in, which makes them choose another password. The
   settings create accounts only while the installation has no administrator; left in place
   afterwards they create nothing and the server warns about them at every start.
4. `systemctl start kikkuroku-migrate`, then `systemctl enable --now kikkuroku`.

Upgrades:

1. Install the new binary on one VM and run `systemctl start kikkuroku-migrate`.
2. Then, one VM at a time: install the binary and run `systemctl restart kikkuroku`.

On `SIGTERM` an instance fails its readiness check for `shutdown.delay_secs` while it still
serves, then finishes the requests in flight. Point the load balancer's health check at
`http://<vm>:9000/health/ready` with an interval below `shutdown.delay_secs`.

The management port (health and metrics) listens on loopback unless `management.bind` names
another address: set it to the VM's private address, as the sample `kikkuroku.toml` does, and
let only the load balancers and the metrics scraper reach port 9000 (host firewall or security
group). `/metrics` and the reasons in the health report are served without credentials unless
`management.metrics_token` is set (`LoadCredential` it like the other secrets and name it as
`file:` reference); the server warns at startup while the listener is reachable from other
hosts without one.

## Realms as files

Realms can be kept as realm documents (`docs/migration/m9-export-import.md`) next to the
deployment. `import/system/example.yaml` is one to start from: a realm `example` with a browser
application (`example-web`, a public client with PKCE), the API it calls (`example-api`, holding
the roles `reader` and `editor`), a worker calling the API with its own keys (`example-worker`,
client credentials with `private_key_jwt`), an `api` scope granting the API's audience and roles,
the realm roles `user` and `admin`, and the groups `admins` and `editors`. It holds no users and
no secrets. A test imports it, so it stays valid.

From the command line, against the configured storage:

```sh
kc-server import --tenant system --file deploy/import/system/example.yaml --dry-run
kc-server import --tenant system --file deploy/import/system/example.yaml
```

At every start, from `import.directory`, which holds one directory per tenant (`system` here):
new realms are created, existing ones skipped, or with `import.existing = "converge"` brought
back to their documents. Instances starting together import one after the other; the others
wait (see `docs/migration/m21-ha.md`, "Periodic jobs"), so a large import delays their start
too.

- VMs: copy `import/` to `/etc/kikkuroku/import` and add `[import]` with
  `directory = "/etc/kikkuroku/import"` to `kikkuroku.toml`.
- Kubernetes: put the documents into a ConfigMap
  (`kubectl -n identity create configmap kikkuroku-realms --from-file=deploy/import/system/`) and
  mount it:

  ```yaml
  config:
    import:
      directory: /realms
      existing: converge
  extraVolumes:
    - name: realms
      configMap:
        name: kikkuroku-realms
  extraVolumeMounts:
    - name: realms
      mountPath: /realms/system
      readOnly: true
  ```

`kc-server schema` prints the documents' JSON Schema for editors and validators.

## Login page theme

Realms choose a layout, a colour, a logo and a panel picture through the admin API
(`/settings/theme`). The operator can go further, for every realm: files in `theme.directory`
replace the built-in theme's files of the same path. Pages are templates in `templates/`
(`base.html` is the layout around every page, `macros.html` holds the shared pieces); the
stylesheet and the WebAuthn script are in `static/`. `kc-server theme list` prints every path;
`kc-server theme eject templates/login.html static/login.css --directory theme` copies built-in
files to start from (`--force` replaces files already there). The directory is read again every
`theme.reload_interval_secs` (2 by default), so changes take effect without a restart; files that
do not make a theme are logged and leave the current one. A directory that makes no theme stops
the start.

- VMs: `[theme]` with `directory = "/etc/kikkuroku/theme"` in `kikkuroku.toml`.
- Kubernetes: one ConfigMap per folder, mounted without `subPath`, so updates reach running pods:

  ```yaml
  config:
    theme:
      directory: /theme
  extraVolumes:
    - name: theme-templates
      configMap:
        name: kikkuroku-theme-templates
    - name: theme-static
      configMap:
        name: kikkuroku-theme-static
  extraVolumeMounts:
    - name: theme-templates
      mountPath: /theme/templates
      readOnly: true
    - name: theme-static
      mountPath: /theme/static
      readOnly: true
  ```
