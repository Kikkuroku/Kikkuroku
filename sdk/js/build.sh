#!/bin/sh
# Builds the JavaScript examples into the fixtures the server's tests load, with jco's QuickJS
# backend (about 1.4 MiB per component; needs Node.js).
set -eu
js="$(cd "$(dirname "$0")" && pwd)"
fixtures="$js/../../crates/kc-wasm/tests/fixtures/examples"
cd "$js"
npm ci --no-audit --no-fund --silent
mkdir -p "$fixtures"
npx jco componentize examples/attribute-claim.js \
    --wit ../../wit/extension.wit --world-name protocol-mapper-component \
    --backend qjs --backend-qjs-disable-async \
    -o "$fixtures/js_attribute_claim.wasm"
