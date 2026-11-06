#![allow(
    missing_debug_implementations,
    unreachable_pub,
    clippy::all,
    clippy::pedantic,
    reason = "generated from the WIT package"
)]

/// What every component exports, and the imports every world shares.
pub(crate) mod plugin {
    wasmtime::component::bindgen!({
        path: "../../wit",
        world: "plugin-component",
        exports: { default: async },
    });
}

pub(crate) mod protocol_mapper {
    wasmtime::component::bindgen!({
        path: "../../wit",
        world: "protocol-mapper-component",
        exports: { default: async },
        with: {
            "kikkuroku:extension/types": super::plugin::kikkuroku::extension::types,
            "kikkuroku:extension/log": super::plugin::kikkuroku::extension::log,
        },
    });
}

pub(crate) mod profile_validator {
    wasmtime::component::bindgen!({
        path: "../../wit",
        world: "profile-validator-component",
        exports: { default: async },
        with: {
            "kikkuroku:extension/types": super::plugin::kikkuroku::extension::types,
            "kikkuroku:extension/log": super::plugin::kikkuroku::extension::log,
        },
    });
}

pub(crate) mod event_sink {
    wasmtime::component::bindgen!({
        path: "../../wit",
        world: "event-sink-component",
        imports: { "kikkuroku:extension/http.send": async },
        exports: { default: async },
        with: {
            "kikkuroku:extension/types": super::plugin::kikkuroku::extension::types,
            "kikkuroku:extension/log": super::plugin::kikkuroku::extension::log,
        },
    });
}

pub(crate) mod route {
    wasmtime::component::bindgen!({
        path: "../../wit",
        world: "route-component",
        exports: { default: async },
        with: {
            "kikkuroku:extension/types": super::plugin::kikkuroku::extension::types,
            "kikkuroku:extension/log": super::plugin::kikkuroku::extension::log,
            "kikkuroku:extension/http": super::event_sink::kikkuroku::extension::http,
        },
    });
}

pub(crate) mod idp_mapper {
    wasmtime::component::bindgen!({
        path: "../../wit",
        world: "idp-mapper-component",
        exports: { default: async },
        with: {
            "kikkuroku:extension/types": super::plugin::kikkuroku::extension::types,
            "kikkuroku:extension/log": super::plugin::kikkuroku::extension::log,
        },
    });
}

pub(crate) mod authenticator {
    wasmtime::component::bindgen!({
        path: "../../wit",
        world: "authenticator-component",
        exports: { default: async },
        with: {
            "kikkuroku:extension/types": super::plugin::kikkuroku::extension::types,
            "kikkuroku:extension/log": super::plugin::kikkuroku::extension::log,
            "kikkuroku:extension/http": super::event_sink::kikkuroku::extension::http,
        },
    });
}

pub(crate) mod required_action {
    wasmtime::component::bindgen!({
        path: "../../wit",
        world: "required-action-component",
        exports: { default: async },
        with: {
            "kikkuroku:extension/types": super::plugin::kikkuroku::extension::types,
            "kikkuroku:extension/log": super::plugin::kikkuroku::extension::log,
            "kikkuroku:extension/http": super::event_sink::kikkuroku::extension::http,
            "kikkuroku:extension/pages": super::authenticator::kikkuroku::extension::pages,
        },
    });
}
