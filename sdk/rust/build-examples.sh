#!/bin/sh
# Builds the examples and copies them to the fixtures the server's tests load (needs the
# wasm32-wasip2 target).
set -eu
sdk="$(cd "$(dirname "$0")" && pwd)"
fixtures="$sdk/../../crates/kc-wasm/tests/fixtures/examples"
(cd "$sdk" && cargo build --quiet --release --target wasm32-wasip2 --examples)
mkdir -p "$fixtures"
for example in attribute_claim claim_attributes email_domain admin_audit kafka_events whoami \
    push_approval consent_record; do
    cp "$sdk/target/wasm32-wasip2/release/examples/$example.wasm" "$fixtures/$example.wasm"
done
