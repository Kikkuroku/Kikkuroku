#!/bin/sh
# Builds the Scala example and the test component into the fixtures the server's tests load,
# with scala-wasm (needs sbt, and wit-bindgen-scala 0.1.0 on the PATH).
set -eu
scala="$(cd "$(dirname "$0")" && pwd)"
fixtures="$scala/../../crates/kc-wasm/tests/fixtures/examples"
cd "$scala"
sbt -batch iban/fullLinkJS gcHog/fullLinkJS
mkdir -p "$fixtures"
cp examples/iban/target/scala-2.13/iban-opt/main.wasm "$fixtures/scala_iban.wasm"
cp fixtures/gc-hog/target/scala-2.13/gchog-opt/main.wasm "$fixtures/scala_gc_hog.wasm"
