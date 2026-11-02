#![allow(
    missing_debug_implementations,
    unreachable_pub,
    clippy::all,
    clippy::pedantic,
    reason = "generated from the WIT package"
)]

wasmtime::component::bindgen!({
    path: "../../wit",
    world: "protocol-mapper-component",
    exports: { default: async },
});
