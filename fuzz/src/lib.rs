//! Fuzz harnesses as plain functions: the `fuzz_targets/` binaries call them under libFuzzer,
//! and `tests/` runs them on stable with seeds and random input. Each harness panics only when
//! an oracle is violated.

mod claim_path;
mod form;
mod jws;
mod realm_document;
mod token;
mod webauthn;

pub use claim_path::claim_path;
pub use form::form;
pub use jws::jws;
pub use realm_document::{realm_document, realm_document_yaml};
pub use token::token;
pub use webauthn::webauthn;
