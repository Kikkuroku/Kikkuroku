#!/usr/bin/env bash
# Seeds the database KC_STORAGE__URL names with a tenant mix (KC_LOAD_TENANTS tenants with
# KC_LOAD_USERS users each), serves it with the release server and runs the load test against
# it. The goose report, the summary (JSON) and the per-request table (CSV) land in the report
# directory.
#
#   KC_STORAGE__URL=postgres://kc_app:...@localhost/kc load/run.sh reports/small \
#     --users 50 --increase-rate 10 --run-time 2m
set -euo pipefail

reports=${1:?usage: run.sh <report-directory> [goose options]}
shift
root=$(cd "$(dirname "$0")/.." && pwd)
server=${KC_SERVER:-$root/target/parent/release/kc-server}
load=$root/load/target/release
port=${KC_LOAD_PORT:-18080}
management=${KC_LOAD_MANAGEMENT_PORT:-19000}

export KC_STORAGE__KIND=postgres
export KC_HTTP__BIND=127.0.0.1:$port
export KC_HTTP__PUBLIC_URL=http://localhost:$port
export KC_MANAGEMENT__BIND=127.0.0.1:$management

mkdir -p "$reports/documents"
"$load/kc-load-seed" "$reports/documents"
for document in "$reports"/documents/*.json; do
  "$server" import --strategy skip --file "$document" >/dev/null
done

"$server" >"$reports/server.log" 2>&1 &
serving=$!
trap 'kill $serving 2>/dev/null && wait $serving 2>/dev/null; true' EXIT
until curl -fsS "http://127.0.0.1:$management/health/ready" >/dev/null 2>&1; do
  kill -0 $serving || { cat "$reports/server.log"; exit 1; }
  sleep 0.5
done

KC_LOAD_RESULTS=$reports "$load/kc-load" \
  --host "http://localhost:$port" --report-file "$reports/report.html" "$@"
