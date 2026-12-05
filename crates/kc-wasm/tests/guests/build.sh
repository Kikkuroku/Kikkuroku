#!/bin/sh
# Rebuilds the guest components the tests load from ../fixtures (needs the wasm32-wasip2 target
# and wasm-tools).
set -eu
guests="$(cd "$(dirname "$0")" && pwd)"
for guest in test-mapper test-authenticator mismatched echo; do
    (cd "$guests/$guest" && cargo build --quiet --release --target wasm32-wasip2)
    cp "$guests/$guest/target/wasm32-wasip2/release/$(echo "$guest" | tr - _).wasm" \
        "$guests/../fixtures/$guest.wasm"
done
wasm-tools parse "$guests/two-memories.wat" -o "$guests/../fixtures/two-memories.wasm"
