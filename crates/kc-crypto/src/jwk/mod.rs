mod set;
#[cfg(test)]
mod tests;
mod verify;

use std::collections::BTreeMap;

use aws_lc_rs::digest::{SHA256, digest};
use kc_model::{KeyAlgorithm, KeyManagementAlgorithm};
use serde::{Deserialize, Serialize};

use crate::encoding::{base64url, from_base64url};
use crate::vocabulary::jwk::{
    CURVE, EC, ED25519, EXPONENT, KEY_TYPE, MODULUS, OKP, P256, P384, P521, RSA, X, Y,
};
use crate::x509::{CertificateChain, X509Error, X509ErrorKind, X509Result};

pub use self::set::JwkSet;
pub(crate) use self::verify::{ec_verification, rsa_parameters};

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
    pub alg: Option<JwkAlgorithm>,
    #[serde(rename = "use", default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<String>,
    /// The certificate of this key, then the ones leading to a trust anchor (RFC 7517 section
    /// 4.7). Deserialization and [`Jwk::with_x5c`] check that the first one holds `params`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x5c: Option<CertificateChain>,
}

/// What a JWK is meant for (`alg`): signatures of one algorithm, or receiving content
/// encryption keys encrypted with one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JwkAlgorithm {
    Signature(KeyAlgorithm),
    KeyManagement(KeyManagementAlgorithm),
}

#[derive(Deserialize)]
struct JwkMembers {
    #[serde(flatten)]
    params: JwkParams,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    alg: Option<JwkAlgorithm>,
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
        let canonical = serde_json::Value::Object(
            required
                .into_iter()
                .map(|(member, value)| (member.to_owned(), serde_json::Value::from(value)))
                .collect(),
        )
        .to_string();
        base64url(digest(&SHA256, canonical.as_bytes()).as_ref())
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
    let zeros = bytes.iter().take_while(|&&byte| byte == 0).count();
    bytes.get(zeros..).unwrap_or_default()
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
