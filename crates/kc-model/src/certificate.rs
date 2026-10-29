use serde::{Deserialize, Serialize};

/// An X.509 certificate as the standard base64 of its DER, the way SAML metadata and `x5c`
/// carry it. What it holds is checked where it is read.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct X509Certificate(String);

impl X509Certificate {
    pub fn new(base64: impl Into<String>) -> Self {
        Self(base64.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}
