# Scala extensions

Extensions of Kikkuroku in Scala 2.13, compiled to WebAssembly components by
[scala-wasm](https://github.com/scala-wasm/scala-wasm), a fork of Scala.js whose WebAssembly
backend writes standalone components: no JavaScript is involved, hence the `scala.scalajs.wit`
package of its WIT API. The bindings of each project's world are generated from the
repository's `wit/` while compiling; the `main.js` and `__loader.js` files next to `main.wasm`
are left over from Scala.js's output and unused.

```sh
cargo install wit-bindgen-scala --version 0.1.0   # on the PATH while sbt compiles
sbt iban/fullLinkJS                                # examples/iban/target/scala-2.13/iban-opt/main.wasm
./build.sh                                         # the example and the test component, into the server's fixtures
```

- `examples/iban`: a profile validator for bank account numbers (ISO 13616 check digits, the
  countries each use names), the example the documentation shows.
- `fixtures/gc-hog`: keeps as many MiB alive as it is told, for the server's test that the
  garbage-collected heap is bounded by the memory limit.

Scala compiles to Wasm GC, which the server runs with its copying collector: live objects get
about half of `components.memory_mib`. Scala 3 does not build components yet: scala-wasm reads
WIT exports in its Scala 2 compiler plugin only. Writing components:
`docs/customize/extension-examples.mdx`.
