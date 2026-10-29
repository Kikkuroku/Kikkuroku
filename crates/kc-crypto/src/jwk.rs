use std::collections::BTreeMap;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::signature::{
    self, RsaParameters, RsaPublicKeyComponents, UnparsedPublicKey, VerificationAlgorithm,
};
use kc_model::KeyAlgorithm;
use serde::{Deserialize, Serialize};

use crate::encoding::{base64url, from_base64url};
use crate::error::{CryptoError, CryptoResult};
use crate::jws::VerificationKey;
use crate::vocabulary::jwk::{
    CURVE, EC, ED25519, ENCRYPTION_USE, EXPONENT, KEY_TYPE, MODULUS, OKP, P256, P384, P521, RSA,
    UNCOMPRESSED_POINT, X, Y,
};
use crate::x509::{CertificateChain, X509Error, X509ErrorKind, X509Result};

/// A public JSON Web Key (RFC 7517). Unknown members are ignored; an `x5c` whose first
/// certificate holds another key than the JWK is rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "JwkMembers")]
pub struct Jwk {
    #[serde(flatten)]
    pub params: JwkParams,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<KeyAlgorithm>,
    #[serde(rename = "use", default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<String>,
    /// The certificate of this key, then the ones leading to a trust anchor (RFC 7517 section
    /// 4.7). Deserialization and [`Jwk::with_x5c`] check that the first one holds `params`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x5c: Option<CertificateChain>,
}

#[derive(Deserialize)]
struct JwkMembers {
    #[serde(flatten)]
    params: JwkParams,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    alg: Option<KeyAlgorithm>,
    #[serde(rename = "use", default)]
    usage: Option<String>,
    #[serde(default)]
    x5c: Option<CertificateChain>,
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

    /// The key named `kid` that is not for encryption; without `kid`, the only such key.
    pub fn signing_key(&self, kid: Option<&str>) -> Option<&Jwk> {
        let signing: Vec<&Jwk> = self
            .keys
            .iter()
            .filter(|key| key.usage.as_deref() != Some(ENCRYPTION_USE))
            .collect();
        match (kid, signing.as_slice()) {
            (Some(kid), _) => signing
                .into_iter()
                .find(|key| key.kid.as_deref() == Some(kid)),
            (None, [only]) => Some(only),
            (None, _) => None,
        }
    }
}

impl TryFrom<JwkMembers> for Jwk {
    type Error = X509Error;

    fn try_from(members: JwkMembers) -> X509Result<Self> {
        let jwk = Self {
            params: members.params,
            kid: members.kid,
            alg: members.alg,
            usage: members.usage,
            x5c: None,
        };
        match members.x5c {
            Some(chain) => jwk.with_x5c(chain),
            None => Ok(jwk),
        }
    }
}

impl Jwk {
    /// This key with `chain` as its `x5c`; fails unless the chain's leaf holds this key.
    pub fn with_x5c(self, chain: CertificateChain) -> X509Result<Self> {
        if chain.leaf().public_jwk()?.params.same_key(&self.params) {
            Ok(Self {
                x5c: Some(chain),
                ..self
            })
        } else {
            Err(X509ErrorKind::KeyMismatch.into())
        }
    }

    /// RFC 7638 thumbprint (SHA-256, base64url).
    #[expect(
        clippy::missing_panics_doc,
        reason = "a map of strings always serializes"
    )]
    pub fn thumbprint(&self) -> String {
        let required: BTreeMap<&str, &str> = match &self.params {
            JwkParams::Rsa { n, e } => BTreeMap::from([
                (EXPONENT, e.as_str()),
                (KEY_TYPE, RSA),
                (MODULUS, n.as_str()),
            ]),
            JwkParams::Ec { crv, x, y } => BTreeMap::from([
                (CURVE, crv.name()),
                (KEY_TYPE, EC),
                (X, x.as_str()),
                (Y, y.as_str()),
            ]),
            JwkParams::Okp { crv, x } => {
                BTreeMap::from([(CURVE, crv.name()), (KEY_TYPE, OKP), (X, x.as_str())])
            }
        };
        let canonical = serde_json::to_vec(&required).expect("a map of strings serializes");
        base64url(digest(&SHA256, &canonical).as_ref())
    }
}

impl JwkParams {
    /// Whether both describe the same public key, leading zeros of RSA integers aside.
    pub(crate) fn same_key(&self, other: &Self) -> bool {
        let same = |left: &str, right: &str| {
            from_base64url(left)
                .ok()
                .zip(from_base64url(right).ok())
                .is_some_and(|(left, right)| {
                    without_leading_zeros(&left) == without_leading_zeros(&right)
                })
        };
        match (self, other) {
            (Self::Rsa { n, e }, Self::Rsa { n: n2, e: e2 }) => same(n, n2) && same(e, e2),
            (
                Self::Ec { crv, x, y },
                Self::Ec {
                    crv: crv2,
                    x: x2,
                    y: y2,
                },
            ) => crv == crv2 && x == x2 && y == y2,
            (Self::Okp { crv, x }, Self::Okp { crv: crv2, x: x2 }) => crv == crv2 && x == x2,
            _ => false,
        }
    }
}

/// `bytes` without leading zero bytes, as big-endian integers are written in JWKs.
pub(crate) fn without_leading_zeros(bytes: &[u8]) -> &[u8] {
    &bytes[bytes.iter().take_while(|&&byte| byte == 0).count()..]
}

impl EcCurve {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::P256 => P256,
            Self::P384 => P384,
            Self::P521 => P521,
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

impl OkpCurve {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Ed25519 => ED25519,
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
                    let point: Vec<u8> = [
                        vec![UNCOMPRESSED_POINT],
                        from_base64url(x)?,
                        from_base64url(y)?,
                    ]
                    .concat();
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
    use crate::vocabulary::jwk::SIGNATURE_USE;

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

    #[test]
    fn signing_keys_skip_encryption_keys() {
        const SIGNING: &str = "sig-key";
        const ENCRYPTING: &str = "enc-key";
        let key = |kid: &str, usage: &str| Jwk {
            params: JwkParams::Okp {
                crv: OkpCurve::Ed25519,
                x: kid.to_owned(),
            },
            kid: Some(kid.to_owned()),
            alg: None,
            usage: Some(usage.to_owned()),
            x5c: None,
        };
        let set = JwkSet {
            keys: vec![key(SIGNING, SIGNATURE_USE), key(ENCRYPTING, ENCRYPTION_USE)],
        };
        let kid = |found: Option<&Jwk>| found.and_then(|key| key.kid.clone());
        assert_eq!(
            kid(set.signing_key(Some(SIGNING))).as_deref(),
            Some(SIGNING)
        );
        assert_eq!(kid(set.signing_key(None)).as_deref(), Some(SIGNING));
        assert_eq!(set.signing_key(Some(ENCRYPTING)), None);
        let two = JwkSet {
            keys: vec![key(SIGNING, SIGNATURE_USE), key(ENCRYPTING, SIGNATURE_USE)],
        };
        assert_eq!(two.signing_key(None), None);
    }
}
