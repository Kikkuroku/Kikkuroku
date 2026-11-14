//! Where the server connects on realms' behalf: identity providers, clients' URLs, SMTP and
//! LDAP servers. Public addresses, and the networks the operator allows.

#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

mod address;
mod destinations;
mod error;
#[cfg(feature = "reqwest")]
mod http;

pub use self::address::public;
pub use self::destinations::{Destinations, Plaintext};
pub use self::error::{Unreachable, UnreachableKind};
