//! Enveloped XML signatures (XML Signature Syntax and Processing 1.1) as SAML uses them.

mod algorithm;
mod sign;
mod verify;

pub use algorithm::{DigestMethod, SignatureMethod};
pub use sign::{Placement, sign_enveloped};
pub use verify::{Verified, verify_enveloped};
