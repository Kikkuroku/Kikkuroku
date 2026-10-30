//! Algorithms of JSON Web Encryption (RFC 7516, RFC 7518), serialized with their JOSE names.

use serde::{Deserialize, Serialize};

/// How the content encryption key of a JWE reaches its recipient (`alg`).
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum KeyManagementAlgorithm {
    /// RSA-OAEP with SHA-1 and MGF1 with SHA-1.
    #[serde(rename = "RSA-OAEP")]
    RsaOaep,
    /// RSA-OAEP with SHA-256 and MGF1 with SHA-256.
    #[serde(rename = "RSA-OAEP-256")]
    RsaOaep256,
}

impl KeyManagementAlgorithm {
    pub const ALL: [Self; 2] = [Self::RsaOaep, Self::RsaOaep256];
}

/// How the content of a JWE is encrypted (`enc`).
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
pub enum ContentEncryptionAlgorithm {
    /// AES-128 in CBC mode with HMAC SHA-256; OpenID Connect's default.
    #[default]
    #[serde(rename = "A128CBC-HS256")]
    A128CbcHs256,
    #[serde(rename = "A256CBC-HS512")]
    A256CbcHs512,
    #[serde(rename = "A128GCM")]
    A128Gcm,
    #[serde(rename = "A256GCM")]
    A256Gcm,
}

impl ContentEncryptionAlgorithm {
    pub const ALL: [Self; 4] = [
        Self::A128CbcHs256,
        Self::A256CbcHs512,
        Self::A128Gcm,
        Self::A256Gcm,
    ];
}

/// How content is encrypted for one party: the key management and the content encryption
/// algorithm.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct JweAlgorithms {
    pub key_management: KeyManagementAlgorithm,
    #[serde(default)]
    pub content: ContentEncryptionAlgorithm,
}
