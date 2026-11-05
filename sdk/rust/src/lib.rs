//! Extensions of Kikkuroku as WebAssembly components, written in Rust.
//!
//! [`bindings!`] generates the bindings of a component implementing the extension points it
//! names; the component implements `plugin::Guest` and the trait of each point, and exports
//! itself with `export!`:
//!
//! ```ignore
//! kikkuroku_extension::bindings!(protocol_mapper);
//!
//! use kikkuroku_extension::payload::Subject;
//! use kikkuroku_extension::types::Failure;
//! use plugin::{ExtensionPoint, Metadata};
//! use protocol_mapper::{Mapping, Token};
//!
//! struct Mapper;
//!
//! impl plugin::Guest for Mapper {
//!     fn describe() -> Metadata {
//!         Metadata {
//!             name: "username-claim".to_owned(),
//!             version: "1.0.0".to_owned(),
//!             points: vec![ExtensionPoint::ProtocolMapper],
//!             installation_schema: None,
//!             usage_schema: None,
//!             hosts: Vec::new(),
//!         }
//!     }
//! }
//!
//! impl protocol_mapper::Guest for Mapper {
//!     fn map_claims(mapping: Mapping) -> Result<Token, Failure> {
//!         let subject: Subject = kikkuroku_extension::json::parse(&mapping.subject)?;
//!         let mut claims = kikkuroku_extension::json::object(&mapping.token.claims)?;
//!         claims.insert("login".to_owned(), subject.user.username.into());
//!         Ok(Token {
//!             claims: kikkuroku_extension::json::write(&claims)?,
//!             ..mapping.token
//!         })
//!     }
//! }
//!
//! export!(Mapper);
//! ```
//!
//! Build with `cargo build --release --target wasm32-wasip2`; the `.wasm` file is the component.

pub mod failure;
pub mod json;
pub mod logging;
pub mod outbound;
pub mod payload;

#[allow(
    missing_debug_implementations,
    unreachable_pub,
    clippy::all,
    clippy::pedantic,
    reason = "generated from the WIT package"
)]
mod shared {
    wit_bindgen::generate!({
        inline: "
            package kikkuroku:sdk;

            world shared {
                import kikkuroku:extension/types@0.1.0;
                import kikkuroku:extension/log@0.1.0;
                import kikkuroku:extension/http@0.1.0;
            }
        ",
        path: "../../wit",
        world: "kikkuroku:sdk/shared",
        generate_all,
    });
}

/// The server's interfaces every component may import: `types`, `log`, and `http` for the
/// points that send requests.
pub use shared::kikkuroku::extension::{http, log, types};

#[doc(hidden)]
pub mod __private {
    pub use wit_bindgen;
}

include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
