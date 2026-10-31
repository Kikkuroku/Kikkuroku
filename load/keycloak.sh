#!/usr/bin/env bash
# Runs the load test against Keycloak for comparison: seeds one realm per tenant of the mix
# (KC_LOAD_TENANTS realms with KC_LOAD_USERS users each), starts Keycloak in a container on the
# database KC_LOAD_KEYCLOAK_DB names (a JDBC URL, with KC_LOAD_KEYCLOAK_DB_USER and
# KC_LOAD_KEYCLOAK_DB_PASSWORD), warms its JIT up and runs the same scenarios. The report
# directory gets the same files as run.sh's.
#
#   KC_LOAD_KEYCLOAK_DB=jdbc:postgresql://localhost:5432/keycloak \
#   KC_LOAD_KEYCLOAK_DB_USER=keycloak KC_LOAD_KEYCLOAK_DB_PASSWORD=... \
#     load/keycloak.sh reports/keycloak --users 50 --increase-rate 10 --run-time 2m
set -euo pipefail

reports=${1:?usage: keycloak.sh <report-directory> [goose options]}
shift
root=$(cd "$(dirname "$0")/.." && pwd)
load=$root/load/target/release
image=${KC_LOAD_KEYCLOAK_IMAGE:-quay.io/keycloak/keycloak:26.8.1}
container=${KC_LOAD_KEYCLOAK_CONTAINER:-kc-load-keycloak}
port=${KC_LOAD_PORT:-18180}
management=${KC_LOAD_MANAGEMENT_PORT:-19180}
warmup=${KC_LOAD_WARMUP:-60s}

export KC_LOAD_SERVER=keycloak
mkdir -p "$reports/import"
"$load/kc-load-seed" "$reports/import"

docker create --name "$container" --network host \
  -e KC_DB=postgres \
  -e KC_DB_URL="${KC_LOAD_KEYCLOAK_DB:?a JDBC URL}" \
  -e KC_DB_USERNAME="${KC_LOAD_KEYCLOAK_DB_USER:?}" \
  -e KC_DB_PASSWORD="${KC_LOAD_KEYCLOAK_DB_PASSWORD:?}" \
  -e KC_HTTP_ENABLED=true \
  -e KC_HTTP_HOST=127.0.0.1 \
  -e KC_HTTP_PORT="$port" \
  -e KC_HTTP_MANAGEMENT_HOST=127.0.0.1 \
  -e KC_HTTP_MANAGEMENT_PORT="$management" \
  -e KC_HOSTNAME_STRICT=false \
  -e KC_HEALTH_ENABLED=true \
  -e KC_CACHE=local \
  "$image" start --import-realm >/dev/null
trap 'docker logs "$container" >"$reports/server.log" 2>&1; docker rm -f "$container" >/dev/null' EXIT
tar -C "$reports" -c import | docker cp - "$container:/opt/keycloak/data"
docker start "$container" >/dev/null
until curl -fsS "http://127.0.0.1:$management/health/ready" >/dev/null 2>&1; do
  [ "$(docker inspect -f '{{.State.Running}}' "$container")" = true ] || exit 1
  sleep 1
done

"$load/kc-load" --host "http://localhost:$port" --users 20 --increase-rate 20 \
  --run-time "$warmup" --quiet --no-print-metrics >/dev/null 2>&1 || true
KC_LOAD_RESULTS=$reports "$load/kc-load" \
  --host "http://localhost:$port" --report-file "$reports/report.html" "$@"
