use std::fmt;
use std::str::FromStr;

use aws_lc_rs::digest::SHA256;

use crate::encoding::from_base64url;
use crate::token_hash::fingerprint;
use crate::x509::error::{X509Error, X509Result};

/// The SHA-256 thumbprint of a certificate's DER, base64url-encoded: the value of `x5t#S256`
/// (RFC 7515 section 4.1.8, RFC 8705 section 3.1).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CertificateThumbprint(String);

impl CertificateThumbprint {
    pub(crate) fn of(der: &[u8]) -> Self {
        Self(fingerprint(der))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CertificateThumbprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Accepts the base64url encoding of exactly one SHA-256 digest.
impl FromStr for CertificateThumbprint {
    type Err = X509Error;

    fn from_str(text: &str) -> X509Result<Self> {
        from_base64url(text)
            .ok()
            .filter(|digest| digest.len() == SHA256.output_len())
            .map(|_| Self(text.to_owned()))
            .ok_or_else(X509Error::malformed)
    }
}
