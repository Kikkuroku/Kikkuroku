#!/bin/sh
# Rebuilds the guest components the tests load from ../fixtures (needs the wasm32-wasip2 target).
set -eu
cd "$(dirname "$0")/test-mapper"
cargo build --quiet --release --target wasm32-wasip2
cp target/wasm32-wasip2/release/test_mapper.wasm ../../fixtures/test-mapper.wasm
