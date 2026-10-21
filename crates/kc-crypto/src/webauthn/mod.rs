//! Web Authentication ceremonies (W3C WebAuthn Level 3) for relying parties: options for the
//! browser and verification of its responses.

mod cbor;
mod cose;
mod error;

pub use self::cose::{CoseKey, cose_identifier};
pub use self::error::{WebAuthnError, WebAuthnErrorKind, WebAuthnResult};
