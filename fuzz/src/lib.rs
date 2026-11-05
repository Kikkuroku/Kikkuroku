//! Fuzz harnesses as plain functions: the `fuzz_targets/` binaries call them under libFuzzer,
//! and `tests/` runs them on stable with seeds and random input. Each harness panics only when
//! an oracle is violated.

mod authorization_request;
mod claim_path;
mod component;
mod cookies;
mod form;
mod jws;
mod realm_document;
mod saml_binding;
mod saml_metadata;
mod token;
mod webauthn;
mod xml;

pub use authorization_request::authorization_request;
pub use claim_path::claim_path;
pub use component::{component_calls, component_load, component_schema};
pub use cookies::cookies;
pub use form::form;
pub use jws::jws;
pub use realm_document::{realm_document, realm_document_yaml};
pub use saml_binding::saml_binding;
pub use saml_metadata::saml_metadata;
pub use token::token;
pub use webauthn::webauthn;
pub use xml::xml;
