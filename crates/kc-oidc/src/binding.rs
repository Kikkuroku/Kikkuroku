//! What tokens are bound to: a DPoP key (RFC 9449) or a TLS client certificate (RFC 8705).

use kc_crypto::x509::CertificateThumbprint;
use serde::{Deserialize, Serialize};

use crate::dpop::DpopKey;

/// The `cnf` claim of bound tokens (RFC 7800).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Confirmation {
    /// The thumbprint of the DPoP key (RFC 9449 section 6.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jkt: Option<String>,
    /// The thumbprint of the TLS client certificate (RFC 8705 section 3.1).
    #[serde(rename = "x5t#S256", default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
}

impl Confirmation {
    /// The binding to `dpop` and `certificate`; `None` without either.
    #[must_use]
    pub fn of(dpop: Option<&DpopKey>, certificate: Option<&CertificateThumbprint>) -> Option<Self> {
        (dpop.is_some() || certificate.is_some()).then(|| Self {
            jkt: dpop.map(|key| key.jkt.clone()),
            certificate: certificate.map(|thumbprint| thumbprint.as_str().to_owned()),
        })
    }

    /// Whether a request proving `dpop` and presenting `certificate` holds the key and the
    /// certificate this binds to.
    #[must_use]
    pub fn held_by(
        &self,
        dpop: Option<&DpopKey>,
        certificate: Option<&CertificateThumbprint>,
    ) -> bool {
        self.key_held_by(dpop) && self.certificate_held_by(certificate)
    }

    /// Whether `dpop` is the key this binds to, if it binds to one.
    #[must_use]
    pub fn key_held_by(&self, dpop: Option<&DpopKey>) -> bool {
        self.jkt
            .as_deref()
            .is_none_or(|jkt| dpop.is_some_and(|key| key.jkt == jkt))
    }

    /// Whether `certificate` is the certificate this binds to, if it binds to one.
    #[must_use]
    pub fn certificate_held_by(&self, certificate: Option<&CertificateThumbprint>) -> bool {
        self.certificate
            .as_deref()
            .is_none_or(|bound| certificate.is_some_and(|presented| presented.as_str() == bound))
    }
}
