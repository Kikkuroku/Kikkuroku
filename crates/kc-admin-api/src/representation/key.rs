use kc_crypto::x509::Certificate;
use kc_crypto::{
    DecryptionKey, ImportedMaterial, SigningKey, Zeroizing, from_base64, pkcs8_from_pem,
};
use kc_model::{KeyStatus, RealmKey, RealmKeyAlgorithm, RealmKeyId, Secret, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::AdminError;
use crate::violation::Refusal;

/// A realm key without its private part. Read-only.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct KeyRepresentation {
    pub id: RealmKeyId,
    /// What tokens name the key by in their `kid` header.
    pub kid: String,
    pub algorithm: RealmKeyAlgorithm,
    /// `active` keys sign and verify, `passive` ones only verify, `disabled` ones neither;
    /// active RSA-OAEP keys are encrypted for and decrypt, passive ones only decrypt.
    pub status: KeyStatus,
    /// Among the active keys of an algorithm, the highest signs.
    pub priority: i32,
    pub created_at: Timestamp,
    /// The public key as a JWK; none for symmetric keys.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<Value>,
    /// The certificate of the public key, as the standard base64 of its DER.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
}

impl KeyRepresentation {
    /// Parses the key to find its public part: CPU-bound for RSA keys.
    #[must_use]
    pub fn of(key: &RealmKey) -> Self {
        let public_key = match key.algorithm {
            RealmKeyAlgorithm::Signing(_) => SigningKey::load(key)
                .ok()
                .and_then(|loaded| loaded.public_jwk()),
            RealmKeyAlgorithm::Encryption(_) => DecryptionKey::load(key)
                .ok()
                .and_then(|loaded| loaded.public_jwk()),
        }
        .and_then(|jwk| serde_json::to_value(jwk).ok());
        Self {
            id: key.id,
            kid: key.kid.clone(),
            algorithm: key.algorithm,
            status: key.status,
            priority: key.priority,
            created_at: key.created_at,
            public_key,
            certificate: key
                .certificate
                .as_ref()
                .map(|certificate| certificate.as_str().to_owned()),
        }
    }
}

/// A key to generate.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewKey {
    pub algorithm: RealmKeyAlgorithm,
    /// Unset: above every key of the algorithm.
    #[serde(default)]
    pub priority: Option<i32>,
    #[serde(default)]
    pub status: KeyStatus,
}

/// A rotation: a new active key of `algorithm` above every other, and the algorithm's other
/// active keys passive.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeyRotation {
    pub algorithm: RealmKeyAlgorithm,
}

/// A key's new status and priority.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeyChange {
    pub status: KeyStatus,
    pub priority: i32,
}

/// A key made elsewhere, to import.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeyImport {
    pub algorithm: RealmKeyAlgorithm,
    pub material: KeyImportMaterial,
    /// Unset: above every key of the algorithm.
    #[serde(default)]
    pub priority: Option<i32>,
    #[serde(default)]
    pub status: KeyStatus,
}

/// The private part of a key to import.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum KeyImportMaterial {
    /// An asymmetric key: its PKCS #8 private key in PEM (`PRIVATE KEY`), and the certificate
    /// of its public key in PEM; without one, a self-signed certificate is made.
    PrivateKey {
        pem: Secret,
        #[serde(default)]
        certificate: Option<String>,
    },
    /// An HMAC key: the standard base64 of its secret.
    Secret { base64: Secret },
}

impl KeyImportMaterial {
    /// The material with its PEM and base64 decoded.
    pub(crate) fn decoded(&self) -> Result<ImportedMaterial, AdminError> {
        match self {
            Self::PrivateKey { pem, certificate } => Ok(ImportedMaterial::Private {
                pkcs8: Zeroizing::new(pkcs8_from_pem(pem.expose()).map_err(unusable)?),
                certificate: certificate
                    .as_deref()
                    .map(Certificate::from_pem)
                    .transpose()
                    .map_err(unusable)?,
            }),
            Self::Secret { base64 } => Ok(ImportedMaterial::Secret(Zeroizing::new(
                from_base64(base64.expose()).map_err(unusable)?,
            ))),
        }
    }
}

/// Key material refused for `reason`.
pub(crate) fn unusable(reason: impl std::fmt::Display) -> AdminError {
    AdminError::invalid(&Refusal::UnusableKey {
        reason: reason.to_string(),
    })
}
