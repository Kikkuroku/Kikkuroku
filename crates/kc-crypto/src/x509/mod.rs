//! X.509 certificates (RFC 5280): parsing, names, public keys, thumbprints, chain validation
//! against trust anchors at a given time, and self-signed certificates of realm keys.

mod alt_name;
mod certificate;
mod chain;
mod error;
mod issue;
mod name;
mod thumbprint;

pub use self::alt_name::SubjectAltName;
pub use self::certificate::{BasicConstraints, Certificate, Validity};
pub use self::chain::{CertificateChain, KeyPurpose, TrustAnchors, TrustedPath};
pub use self::error::{X509Error, X509ErrorKind, X509Result};
pub(crate) use self::issue::self_signed;
pub use self::name::DistinguishedName;
pub use self::thumbprint::CertificateThumbprint;
