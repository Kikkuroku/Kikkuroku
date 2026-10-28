//! Enveloped XML signatures (XML Signature Syntax and Processing 1.1) as SAML uses them.

mod algorithm;
mod key_info;
mod sign;
mod verify;

pub use algorithm::{DigestMethod, SignatureMethod};
pub use key_info::key_info;
pub use sign::{Placement, sign_enveloped};
pub use verify::{Verified, verify_enveloped};
