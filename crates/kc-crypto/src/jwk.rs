use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::signature::{
    self, RsaParameters, RsaPublicKeyComponents, UnparsedPublicKey, VerificationAlgorithm,
};
use kc_model::KeyAlgorithm;
use serde::{Deserialize, Serialize};

use crate::encoding::{base64url, from_base64url};
use crate::error::{CryptoError, CryptoResult};
use crate::jws::VerificationKey;

/// A public JSON Web Key (RFC 7517). Unknown members are ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwk {
    #[serde(flatten)]
    pub params: JwkParams,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<KeyAlgorithm>,
    #[serde(rename = "use", default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kty")]
pub enum JwkParams {
    #[serde(rename = "RSA")]
    Rsa { n: String, e: String },
    #[serde(rename = "EC")]
    Ec { crv: EcCurve, x: String, y: String },
    #[serde(rename = "OKP")]
    Okp { crv: OkpCurve, x: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EcCurve {
    #[serde(rename = "P-256")]
    P256,
    #[serde(rename = "P-384")]
    P384,
    #[serde(rename = "P-521")]
    P521,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OkpCurve {
    Ed25519,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwkSet {
    pub keys: Vec<Jwk>,
}

impl JwkSet {
    pub fn find(&self, kid: &str) -> Option<&Jwk> {
        self.keys.iter().find(|key| key.kid.as_deref() == Some(kid))
    }
}

impl Jwk {
    /// RFC 7638 thumbprint (SHA-256, base64url).
    pub fn thumbprint(&self) -> String {
        let canonical = match &self.params {
            JwkParams::Rsa { n, e } => format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#),
            JwkParams::Ec { crv, x, y } => {
                format!(
                    r#"{{"crv":"{}","kty":"EC","x":"{x}","y":"{y}"}}"#,
                    crv.name()
                )
            }
            JwkParams::Okp { x, .. } => format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#),
        };
        base64url(digest(&SHA256, canonical.as_bytes()).as_ref())
    }
}

impl EcCurve {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
            Self::P521 => "P-521",
        }
    }

    pub(crate) const fn coordinate_len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
            Self::P521 => 66,
        }
    }
}

impl VerificationKey for Jwk {
    fn verify_signature(
        &self,
        algorithm: KeyAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> CryptoResult<()> {
        if self.alg.is_some_and(|alg| alg != algorithm) {
            return Err(CryptoError::algorithm_mismatch(
                "the key is bound to another algorithm",
            ));
        }
        let verified = match (&self.params, algorithm) {
            (JwkParams::Rsa { n, e }, _) => rsa_parameters(algorithm).and_then(|params| {
                let components = RsaPublicKeyComponents {
                    n: from_base64url(n)?,
                    e: from_base64url(e)?,
                };
                Ok(components.verify(params, message, signature))
            })?,
            (JwkParams::Ec { crv, x, y }, _) => {
                ec_verification(*crv, algorithm).and_then(|verification| {
                    let point: Vec<u8> =
                        [vec![0x04], from_base64url(x)?, from_base64url(y)?].concat();
                    Ok(UnparsedPublicKey::new(verification, point).verify(message, signature))
                })?
            }
            (JwkParams::Okp { x, .. }, KeyAlgorithm::EdDsa) => {
                UnparsedPublicKey::new(&signature::ED25519, from_base64url(x)?)
                    .verify(message, signature)
            }
            (JwkParams::Okp { .. }, _) => {
                return Err(CryptoError::algorithm_mismatch("OKP keys only sign EdDSA"));
            }
        };
        verified.map_err(|_| CryptoError::invalid_signature())
    }
}

pub(crate) fn rsa_parameters(algorithm: KeyAlgorithm) -> CryptoResult<&'static RsaParameters> {
    match algorithm {
        KeyAlgorithm::Rs256 => Ok(&signature::RSA_PKCS1_2048_8192_SHA256),
        KeyAlgorithm::Rs384 => Ok(&signature::RSA_PKCS1_2048_8192_SHA384),
        KeyAlgorithm::Rs512 => Ok(&signature::RSA_PKCS1_2048_8192_SHA512),
        KeyAlgorithm::Ps256 => Ok(&signature::RSA_PSS_2048_8192_SHA256),
        KeyAlgorithm::Ps384 => Ok(&signature::RSA_PSS_2048_8192_SHA384),
        KeyAlgorithm::Ps512 => Ok(&signature::RSA_PSS_2048_8192_SHA512),
        _ => Err(CryptoError::algorithm_mismatch(
            "RSA keys only sign RS* and PS*",
        )),
    }
}

pub(crate) fn ec_verification(
    curve: EcCurve,
    algorithm: KeyAlgorithm,
) -> CryptoResult<&'static dyn VerificationAlgorithm> {
    match (curve, algorithm) {
        (EcCurve::P256, KeyAlgorithm::Es256) => Ok(&signature::ECDSA_P256_SHA256_FIXED),
        (EcCurve::P384, KeyAlgorithm::Es384) => Ok(&signature::ECDSA_P384_SHA384_FIXED),
        (EcCurve::P521, KeyAlgorithm::Es512) => Ok(&signature::ECDSA_P521_SHA512_FIXED),
        _ => Err(CryptoError::algorithm_mismatch(
            "the curve does not match the algorithm",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_7638_thumbprint() {
        let jwk: Jwk = serde_json::from_str(
            r#"{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}"#,
        )
        .unwrap();
        assert_eq!(
            jwk.thumbprint(),
            "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
        );
        assert_eq!(jwk.alg, Some(KeyAlgorithm::Rs256));
    }

    #[test]
    fn jwks_round_trip_with_unknown_members() {
        let json = r#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"ed","x5t":"ignored"}]}"#;
        let set: JwkSet = serde_json::from_str(json).unwrap();
        assert!(
            set.find("ed")
                .is_some_and(|key| matches!(key.params, JwkParams::Okp { .. }))
        );
        let reparsed: JwkSet = serde_json::from_str(&serde_json::to_string(&set).unwrap()).unwrap();
        assert_eq!(reparsed, set);
    }
}
