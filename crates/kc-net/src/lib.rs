//! Where the server connects on realms' behalf: identity providers, clients' URLs, SMTP and
//! LDAP servers. Public addresses, and the networks the operator allows.

mod address;
mod destinations;
mod error;
#[cfg(feature = "reqwest")]
mod http;

pub use self::address::public;
pub use self::destinations::{Destinations, Plaintext};
pub use self::error::{Unreachable, UnreachableKind};
