# kikkuroku-extension

Extensions of Kikkuroku as WebAssembly components, written in Rust: `bindings!` generates the
bindings of the extension points a component implements, and the crate reads the documents the
server passes. How to write, build and install components: `docs/extensions.md`.

```sh
cargo test                                                   # the crate's own tests
cargo build --release --target wasm32-wasip2 --examples      # the examples
./build-examples.sh                                          # and the server's fixtures
```
