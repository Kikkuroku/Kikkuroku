use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::certificate::X509Certificate;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{RealmId, RealmKeyId, TenantId};
use crate::realm::SignatureAlgorithm;
use crate::secret::Secret;

/// A realm's key, which signs or which content is encrypted for. `kid` is unique within the
/// realm and is what tokens and encrypted content reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmKey {
    pub id: RealmKeyId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub kid: String,
    pub algorithm: RealmKeyAlgorithm,
    pub status: KeyStatus,
    /// Among active keys of an algorithm the highest priority signs.
    pub priority: i32,
    /// Immutable once stored.
    pub material: KeyMaterial,
    /// A certificate of the public key of an asymmetric key; immutable once stored.
    #[serde(default)]
    pub certificate: Option<X509Certificate>,
    pub created_at: Timestamp,
}

impl RealmKey {
    #[must_use]
    pub fn new(
        id: RealmKeyId,
        realm: RealmContext,
        kid: impl Into<String>,
        algorithm: impl Into<RealmKeyAlgorithm>,
        material: KeyMaterial,
        created_at: Timestamp,
    ) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            kid: kid.into(),
            algorithm: algorithm.into(),
            status: KeyStatus::Active,
            priority: 0,
            material,
            certificate: None,
            created_at,
        }
    }

    #[must_use]
    pub fn with_certificate(self, certificate: X509Certificate) -> Self {
        Self {
            certificate: Some(certificate),
            ..self
        }
    }

    #[must_use]
    pub fn with_status(self, status: KeyStatus) -> Self {
        Self { status, ..self }
    }

    #[must_use]
    pub fn with_priority(self, priority: i32) -> Self {
        Self { priority, ..self }
    }

    pub const fn signs(&self) -> bool {
        matches!(self.status, KeyStatus::Active)
    }

    pub const fn verifies(&self) -> bool {
        matches!(self.status, KeyStatus::Active | KeyStatus::Passive)
    }
}

impl_realm_scoped!(RealmKey => RealmKey);

/// JWS algorithms keys can be used with, serialized with their JOSE names.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum KeyAlgorithm {
    #[serde(rename = "RS256")]
    Rs256,
    #[serde(rename = "RS384")]
    Rs384,
    #[serde(rename = "RS512")]
    Rs512,
    #[serde(rename = "PS256")]
    Ps256,
    #[serde(rename = "PS384")]
    Ps384,
    #[serde(rename = "PS512")]
    Ps512,
    #[serde(rename = "ES256")]
    Es256,
    #[serde(rename = "ES384")]
    Es384,
    #[serde(rename = "ES512")]
    Es512,
    #[serde(rename = "EdDSA")]
    EdDsa,
    #[serde(rename = "HS256")]
    Hs256,
    #[serde(rename = "HS384")]
    Hs384,
    #[serde(rename = "HS512")]
    Hs512,
}

impl KeyAlgorithm {
    pub const ALL: [Self; 13] = [
        Self::Rs256,
        Self::Rs384,
        Self::Rs512,
        Self::Ps256,
        Self::Ps384,
        Self::Ps512,
        Self::Es256,
        Self::Es384,
        Self::Es512,
        Self::EdDsa,
        Self::Hs256,
        Self::Hs384,
        Self::Hs512,
    ];

    /// Symmetric keys never appear in a JWKS.
    pub const fn is_symmetric(self) -> bool {
        matches!(self, Self::Hs256 | Self::Hs384 | Self::Hs512)
    }
}

impl From<SignatureAlgorithm> for KeyAlgorithm {
    fn from(algorithm: SignatureAlgorithm) -> Self {
        match algorithm {
            SignatureAlgorithm::Rs256 => Self::Rs256,
            SignatureAlgorithm::Rs384 => Self::Rs384,
            SignatureAlgorithm::Rs512 => Self::Rs512,
            SignatureAlgorithm::Ps256 => Self::Ps256,
            SignatureAlgorithm::Ps384 => Self::Ps384,
            SignatureAlgorithm::Ps512 => Self::Ps512,
            SignatureAlgorithm::Es256 => Self::Es256,
            SignatureAlgorithm::Es384 => Self::Es384,
            SignatureAlgorithm::Es512 => Self::Es512,
            SignatureAlgorithm::EdDsa => Self::EdDsa,
        }
    }
}

/// Algorithms content is encrypted for keys with, serialized with their JOSE names.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum EncryptionAlgorithm {
    /// RSA-OAEP key transport; the digest is the encrypting party's to name.
    #[serde(rename = "RSA-OAEP")]
    RsaOaep,
}

impl EncryptionAlgorithm {
    pub const ALL: [Self; 1] = [Self::RsaOaep];
}

/// What a realm key does, serialized with the JOSE name of its algorithm.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RealmKeyAlgorithm {
    /// Signs with the algorithm.
    Signing(KeyAlgorithm),
    /// Content is encrypted for the key with the algorithm.
    Encryption(EncryptionAlgorithm),
}

impl RealmKeyAlgorithm {
    pub const fn signing(self) -> Option<KeyAlgorithm> {
        match self {
            Self::Signing(algorithm) => Some(algorithm),
            Self::Encryption(_) => None,
        }
    }
}

impl From<KeyAlgorithm> for RealmKeyAlgorithm {
    fn from(algorithm: KeyAlgorithm) -> Self {
        Self::Signing(algorithm)
    }
}

impl From<EncryptionAlgorithm> for RealmKeyAlgorithm {
    fn from(algorithm: EncryptionAlgorithm) -> Self {
        Self::Encryption(algorithm)
    }
}

#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyStatus {
    /// Signs and verifies; an encryption key is encrypted for and decrypts.
    #[default]
    Active,
    /// Only verifies tokens signed before rotation; an encryption key only decrypts.
    Passive,
    Disabled,
}

/// Private key material: PKCS#8 DER for asymmetric keys, raw bytes for HMAC keys; both
/// base64url-encoded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyMaterial {
    Pkcs8(Secret),
    Symmetric(Secret),
}
