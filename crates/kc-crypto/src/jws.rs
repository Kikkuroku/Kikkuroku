use kc_model::KeyAlgorithm;
use serde::{Deserialize, Serialize};

use crate::encoding::{base64url, from_base64url};
use crate::error::{CryptoError, CryptoResult};
use crate::jwk::Jwk;
use crate::key::SigningKey;
use crate::vocabulary::jwk::PRIVATE_MEMBERS;
use crate::vocabulary::jws::{CRITICAL, JWK, SEPARATOR};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwsHeader {
    pub alg: KeyAlgorithm,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    /// The public key the JWS was signed with; trusted only where a protocol says so (DPoP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwk: Option<Jwk>,
}

impl JwsHeader {
    #[must_use]
    pub fn for_key(key: &SigningKey) -> Self {
        Self {
            alg: key.algorithm(),
            kid: Some(key.kid().to_owned()),
            typ: None,
            jwk: None,
        }
    }

    #[must_use]
    pub fn with_jwk(self, jwk: Jwk) -> Self {
        Self {
            jwk: Some(jwk),
            ..self
        }
    }

    #[must_use]
    pub fn with_typ(self, typ: impl Into<String>) -> Self {
        Self {
            typ: Some(typ.into()),
            ..self
        }
    }
}

pub trait VerificationKey {
    /// Fails unless `signature` over `message` verifies with this key under `algorithm`.
    fn verify_signature(
        &self,
        algorithm: KeyAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> CryptoResult<()>;
}

/// JWS compact serialization of `payload`. The header must name the key's algorithm.
pub fn sign(header: &JwsHeader, payload: &[u8], key: &SigningKey) -> CryptoResult<String> {
    if header.alg != key.algorithm() {
        return Err(CryptoError::algorithm_mismatch(
            "the header names another algorithm than the key",
        ));
    }
    let header = serde_json::to_vec(header).map_err(|e| CryptoError::malformed(e.to_string()))?;
    let signing_input = [base64url(&header), base64url(payload)].join(SEPARATOR);
    key.sign(signing_input.as_bytes())
        .map(|signature| [signing_input, base64url(&signature)].join(SEPARATOR))
}

/// A parsed but not yet verified JWS. Only [`UnverifiedJws::verify`] yields the payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnverifiedJws {
    header: JwsHeader,
    signing_input: String,
    payload: Vec<u8>,
    signature: Vec<u8>,
}

impl UnverifiedJws {
    /// Rejects anything but three parts, unknown algorithms (including `none`), critical
    /// header extensions and a `jwk` header with private key material.
    pub fn parse(compact: &str) -> CryptoResult<Self> {
        let parts: Vec<&str> = compact.split(SEPARATOR).collect();
        let [header, payload, signature] = parts.as_slice() else {
            return Err(CryptoError::malformed("a JWS has exactly three parts"));
        };
        let header_json = from_base64url(header)?;
        let raw: serde_json::Value = serde_json::from_slice(&header_json)
            .map_err(|e| CryptoError::malformed(format!("invalid header: {e}")))?;
        if raw.get(CRITICAL).is_some() {
            return Err(CryptoError::malformed(
                "critical header extensions are not supported",
            ));
        }
        let private_jwk = raw
            .get(JWK)
            .and_then(serde_json::Value::as_object)
            .is_some_and(|jwk| {
                PRIVATE_MEMBERS
                    .iter()
                    .any(|member| jwk.contains_key(*member))
            });
        if private_jwk {
            return Err(CryptoError::malformed(
                "the jwk header must not hold private key material",
            ));
        }
        Ok(Self {
            header: serde_json::from_value(raw)
                .map_err(|e| CryptoError::malformed(format!("invalid header: {e}")))?,
            signing_input: [*header, *payload].join(SEPARATOR),
            payload: from_base64url(payload)?,
            signature: from_base64url(signature)?,
        })
    }

    pub fn header(&self) -> &JwsHeader {
        &self.header
    }

    /// The payload before verification - only for finding the key to verify with (e.g. the
    /// issuer of a client assertion), never for decisions.
    pub fn untrusted_payload(&self) -> &[u8] {
        &self.payload
    }

    /// The payload, if the signature verifies with `key` under the header's algorithm.
    pub fn verify(self, key: &dyn VerificationKey) -> CryptoResult<Vec<u8>> {
        key.verify_signature(
            self.header.alg,
            self.signing_input.as_bytes(),
            &self.signature,
        )
        .map(|()| self.payload)
    }
}
