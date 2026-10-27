use std::error::Error;
use std::fmt;

/// Why a certificate, a chain or a distinguished name was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct X509Error {
    kind: X509ErrorKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum X509ErrorKind {
    /// The input is not a certificate (DER, PEM or base64), a certificate chain, a distinguished
    /// name or a thumbprint.
    Malformed,
    /// The certificate's key is of a type this crate does not use.
    UnsupportedKey,
    /// The first certificate of a JWK's `x5c` holds another key than the JWK.
    KeyMismatch,
    /// A certificate's validity period ended before the time of validation.
    Expired,
    /// A certificate's validity period starts after the time of validation.
    NotYetValid,
    /// No path of valid signatures leads from the leaf to a trust anchor.
    UntrustedIssuer,
    /// A certificate's signature does not verify with its issuer's key, or uses an algorithm
    /// that is not supported.
    InvalidSignature,
    /// A certificate is used against its basic or name constraints: an end entity as issuer,
    /// an authority as leaf, a path longer than an issuer allows.
    ConstraintViolated,
    /// The extended key usage of a certificate on the path excludes the purpose.
    PurposeNotAllowed,
}

impl X509Error {
    pub(crate) const fn new(kind: X509ErrorKind) -> Self {
        Self { kind }
    }

    pub(crate) const fn malformed() -> Self {
        Self::new(X509ErrorKind::Malformed)
    }

    pub const fn kind(&self) -> X509ErrorKind {
        self.kind
    }
}

impl fmt::Display for X509Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.kind {
            X509ErrorKind::Malformed => "the certificate or name is malformed",
            X509ErrorKind::UnsupportedKey => "the certificate's key type is not supported",
            X509ErrorKind::KeyMismatch => "the certificate holds another key than the JWK",
            X509ErrorKind::Expired => "a certificate has expired",
            X509ErrorKind::NotYetValid => "a certificate is not valid yet",
            X509ErrorKind::UntrustedIssuer => "the certificate is not issued by a trust anchor",
            X509ErrorKind::InvalidSignature => "a certificate signature does not verify",
            X509ErrorKind::ConstraintViolated => "a certificate is used against its constraints",
            X509ErrorKind::PurposeNotAllowed => {
                "the certificate's extended key usage excludes the purpose"
            }
        })
    }
}

impl Error for X509Error {}

impl From<X509ErrorKind> for X509Error {
    fn from(kind: X509ErrorKind) -> Self {
        Self::new(kind)
    }
}

pub type X509Result<T> = Result<T, X509Error>;
