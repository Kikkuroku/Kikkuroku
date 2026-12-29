//! Extensions as WebAssembly components (`wit/`, `docs/migration/m24-wasm-extensions.md`): one
//! engine with its limits, loading components, and adapters that implement the server's
//! extension traits with them.

#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

mod action;
mod authenticator;
mod bindings;
mod budget;
mod component;
mod described;
mod error;
mod host;
mod hosts;
mod identity;
mod mapper;
mod observer;
mod outbound;
mod pages;
mod point;
mod route;
mod runtime;
mod settings;
mod sink;
mod subject;
mod text;
mod validator;

pub use self::action::ComponentAction;
pub use self::authenticator::ComponentStep;
pub use self::component::Component;
pub use self::error::{WasmError, WasmErrorKind, WasmResult};
pub use self::identity::ComponentIdpMapper;
pub use self::mapper::ComponentMapper;
pub use self::observer::{Call, CallObserver};
pub use self::outbound::HttpLimits;
pub use self::point::ExtensionPoint;
pub use self::route::{ComponentRoute, RouteRequest, RouteResponse};
pub use self::runtime::{Limits, Runtime, Share, Slots};
pub use self::settings::SettingsSchema;
pub use self::sink::ComponentSink;
pub use self::validator::ComponentValidator;
