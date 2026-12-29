---
title: "Feature flags"
description: "The parts of the server chosen when it is built: what each one adds, which builds have it, and how to build with the ones you need."
---

Some parts of the server are chosen when it is compiled, as Cargo features of the `kc-server`
crate. A server without a feature is smaller and has less in it to attack; settings that need
a missing feature are refused at startup or ignored with a warning, as the table says.

| Feature | Adds | `cargo run` | Container image | Without it |
|---|---|---|---|---|
| `postgres` | The PostgreSQL storage (`storage.kind = "postgres"`): what production runs on. | yes | yes | A configuration asking for PostgreSQL does not start. |
| `memory` | The in-memory storage (`storage.kind = "memory"`), for development and tests: everything is lost when the process stops. | yes | no | A configuration asking for memory storage does not start. |
| `wasm` | Extensions as WebAssembly components: the `components` and `extensions` settings, and components realms upload. See [Writing extensions](../extensions.md). | no | yes | Setting `components.directory` or `components.install` stops the start. |
| `otel` | Sending traces to an OpenTelemetry collector (`telemetry.otlp_endpoint`). | no | no | `telemetry.otlp_endpoint` is ignored, with a warning in the log. |
| `keycloak-compat` | Keycloak's admin REST API on top of the native one, for tools built against Keycloak. See [M23](../migration/m23-keycloak-compat.md). | no | no | Keycloak's admin paths answer 404. |

## Building with the features you need

The default features are `postgres` and `memory`. To choose others, turn the defaults off and
list what you want:

```sh
# A production server with extensions and tracing.
cargo build --release -p kc-server --no-default-features --features "postgres wasm otel"
```

The container image builds with `postgres` and `wasm`; its `FEATURES` build argument chooses
others:

```sh
docker buildx build --file deploy/docker/Dockerfile \
  --build-arg FEATURES="postgres wasm otel keycloak-compat" \
  --tag registry.example.com/kikkuroku:0.1.1 .
```

## Which features a server has

`kc-server --version` prints the version only. To know what a running server was built with,
look at how it was built: the image's `FEATURES` argument, or the `cargo build` command.
