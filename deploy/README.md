# Deploying kikkuroku

Instances are stateless and share one PostgreSQL database; run as many as the load needs behind
a load balancer. Design and the differences to Keycloak: `docs/migration/m21-ha.md`.

## Image

```sh
docker buildx build --platform linux/amd64,linux/arm64 --sbom=true --provenance=mode=max \
  --build-arg VERSION=0.1.0 --build-arg REVISION="$(git rev-parse HEAD)" \
  --tag registry.example.com/kikkuroku:0.1.0 --push .
```

Attestations (`--sbom`, `--provenance`) need a BuildKit builder that supports them, e.g.
`docker buildx create --use --driver docker-container`. `--build-arg FEATURES="postgres otel"`
adds server features (`otel`, `keycloak-compat`).

- `kc-server` on distroless (`gcr.io/distroless/cc-debian13:nonroot`), user 65532.
- Ports 8080 (public) and 9000 (management: `/health/live`, `/health/started`,
  `/health/ready`, `/metrics`).
- Command: `serve` by default; `migrate`, `import`, `export`, `rekey`, `schema` as arguments.
- Runs with a read-only root file system and no capabilities.

## The database

A database owned by a role that is neither superuser nor `BYPASSRLS`:

```sql
CREATE ROLE kikkuroku LOGIN PASSWORD '...';
CREATE DATABASE kikkuroku OWNER kikkuroku;
```

Each instance opens up to `storage.pool.max_connections` (10) connections plus one to listen for
cache invalidations: keep replicas × 11 below the database's `max_connections`. Behind PgBouncer
use session pooling; `LISTEN` does not work in transaction mode.

## Kubernetes

`kubernetes/server` is the server (Deployment, Services, PodDisruptionBudget, autoscaler from 3
to 8 replicas, ConfigMap from `kikkuroku.toml`), `kubernetes/migrate` the migration Job, and
`kubernetes/example` one release of both. Copy `example` into your configuration repository, then:

1. Set the namespace, the image and the job's name (one per release) in its
   `kustomization.yaml`, and the settings in a `kikkuroku.toml` of your own:

   ```yaml
   configMapGenerator:
     - name: kikkuroku
       behavior: replace
       files:
         - kikkuroku.toml
   ```

   `public_url` and `http.proxies.trusted` (the ingress controller's pods) at least.
2. Create the secret once:

   ```sh
   kubectl -n identity create secret generic kikkuroku \
     --from-literal=database-url='postgres://kikkuroku:...@postgres:5432/kikkuroku' \
     --from-literal=key-encryption-key="$(openssl rand -base64 32)" \
     --from-literal=admin-password='...'
   ```

   Keep a copy of the key encryption key: without it the stored secrets are lost.
   `admin-password` is needed on the first start only.
3. Apply the release: `kubectl apply -k .`. The Job migrates the database while the new pods
   wait for it (`storage.migrations = "verify"`); the Deployment then replaces the pods one at a
   time, and the previous release serves until the new pods are ready.

An ingress or gateway routes to the `kikkuroku` service on port 8080; `kikkuroku-management`
(9000) is for probes and Prometheus only.

## VMs (systemd)

1. Install `kc-server` to `/usr/local/bin`, `systemd/kikkuroku.toml` to `/etc/kikkuroku/`
   (with your `public_url` and load balancers), and the units to `/etc/systemd/system/`.
2. Put the secrets into `/etc/kikkuroku/credentials/` (owned by root, mode 0600):
   `database-url` and `key-encryption-key` (`openssl rand -base64 32`).
3. For the first start, write the bootstrap admin into `/etc/kikkuroku/bootstrap.env` (owned by
   root, mode 0600): `KC_BOOTSTRAP__ADMIN_USERNAME=admin` and `KC_BOOTSTRAP__ADMIN_PASSWORD=...`;
   remove the file once the admin changed the password.
4. `systemctl start kikkuroku-migrate`, then `systemctl enable --now kikkuroku`.

Upgrades:

1. Install the new binary on one VM and run `systemctl start kikkuroku-migrate`.
2. Then, one VM at a time: install the binary and run `systemctl restart kikkuroku`.

On `SIGTERM` an instance fails its readiness check for `shutdown.delay_secs` while it still
serves, then finishes the requests in flight. Point the load balancer's health check at
`http://<vm>:9000/health/ready` with an interval below `shutdown.delay_secs`.
