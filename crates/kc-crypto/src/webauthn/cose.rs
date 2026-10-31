use aws_lc_rs::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use kc_model::realm::CoseAlgorithm;

use crate::jwk::EcCurve;
use crate::vocabulary::cose::{ED25519_KEY_LEN, algorithm, curve, key_type, label};
use crate::vocabulary::jwk::UNCOMPRESSED_POINT;
use crate::webauthn::cbor::{self, Value, entry};
use crate::webauthn::error::{WebAuthnError, WebAuthnErrorKind, WebAuthnResult};

/// A credential public key in COSE format (RFC 9052 section 7), restricted to the algorithms
/// the realm policy can name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoseKey {
    algorithm: CoseAlgorithm,
    key: PublicKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PublicKey {
    /// An uncompressed SEC 1 point.
    Ec2 {
        curve: EcCurve,
        point: Vec<u8>,
    },
    Ed25519(Vec<u8>),
    Rsa {
        modulus: Vec<u8>,
        exponent: Vec<u8>,
    },
}

impl CoseKey {
    pub fn parse(bytes: &[u8]) -> WebAuthnResult<Self> {
        cbor::decode(bytes).and_then(|value| Self::from_value(&value))
    }

    pub(crate) fn from_value(value: &Value) -> WebAuthnResult<Self> {
        let entries = value.as_map().ok_or(WebAuthnError::malformed())?;
        let integer = |key: i128| {
            entry(entries, &Value::Integer(key))
                .and_then(Value::as_integer)
                .ok_or(WebAuthnError::malformed())
        };
        let bytes = |key: i128| {
            entry(entries, &Value::Integer(key))
                .and_then(Value::as_bytes)
                .map(<[u8]>::to_vec)
                .ok_or(WebAuthnError::malformed())
        };
        let algorithm = i64::try_from(integer(label::ALGORITHM)?)
            .ok()
            .and_then(algorithm_of)
            .ok_or(WebAuthnErrorKind::UnsupportedAlgorithm)?;
        let key = match (integer(label::KEY_TYPE)?, algorithm) {
            (key_type::EC2, CoseAlgorithm::Es256 | CoseAlgorithm::Es384 | CoseAlgorithm::Es512) => {
                let curve = curve_of(algorithm);
                let (x, y) = (bytes(label::X)?, bytes(label::Y)?);
                let expected = match integer(label::CURVE)? {
                    curve::P256 => EcCurve::P256,
                    curve::P384 => EcCurve::P384,
                    curve::P521 => EcCurve::P521,
                    _ => return Err(WebAuthnErrorKind::UnsupportedAlgorithm.into()),
                };
                let len = curve.coordinate_len();
                if expected != curve || x.len() != len || y.len() != len {
                    return Err(WebAuthnError::malformed());
                }
                PublicKey::Ec2 {
                    curve,
                    point: [vec![UNCOMPRESSED_POINT], x, y].concat(),
                }
            }
            (key_type::OKP, CoseAlgorithm::EdDsa) => {
                let x = bytes(label::X)?;
                if integer(label::CURVE)? != curve::ED25519 {
                    return Err(WebAuthnErrorKind::UnsupportedAlgorithm.into());
                }
                if x.len() != ED25519_KEY_LEN {
                    return Err(WebAuthnError::malformed());
                }
                PublicKey::Ed25519(x)
            }
            (key_type::RSA, CoseAlgorithm::Rs256 | CoseAlgorithm::Ps256) => PublicKey::Rsa {
                modulus: bytes(label::MODULUS)?,
                exponent: bytes(label::EXPONENT)?,
            },
            _ => return Err(WebAuthnError::malformed()),
        };
        Ok(Self { algorithm, key })
    }

    pub const fn algorithm(&self) -> CoseAlgorithm {
        self.algorithm
    }

    /// The SEC 1 uncompressed point of a P-256 key, as `fido-u2f` attestations sign it.
    pub(crate) fn p256_point(&self) -> Option<&[u8]> {
        match &self.key {
            PublicKey::Ec2 {
                curve: EcCurve::P256,
                point,
            } => Some(point),
            _ => None,
        }
    }

    /// Checks a WebAuthn signature: ASN.1 DER for ECDSA, raw for `EdDSA`, PKCS #1 v1.5 or PSS
    /// for RSA.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> WebAuthnResult<()> {
        let verified = match &self.key {
            PublicKey::Ec2 { curve, point } => {
                let verification: &'static signature::EcdsaVerificationAlgorithm = match curve {
                    EcCurve::P256 => &signature::ECDSA_P256_SHA256_ASN1,
                    EcCurve::P384 => &signature::ECDSA_P384_SHA384_ASN1,
                    EcCurve::P521 => &signature::ECDSA_P521_SHA512_ASN1,
                };
                UnparsedPublicKey::new(verification, point).verify(message, signature)
            }
            PublicKey::Ed25519(x) => {
                UnparsedPublicKey::new(&signature::ED25519, x).verify(message, signature)
            }
            PublicKey::Rsa { modulus, exponent } => {
                let parameters = match self.algorithm {
                    CoseAlgorithm::Ps256 => &signature::RSA_PSS_2048_8192_SHA256,
                    _ => &signature::RSA_PKCS1_2048_8192_SHA256,
                };
                RsaPublicKeyComponents {
                    n: modulus,
                    e: exponent,
                }
                .verify(parameters, message, signature)
            }
        };
        verified.map_err(|_| WebAuthnErrorKind::InvalidSignature.into())
    }
}

/// The COSE identifier of `algorithm` (IANA COSE Algorithms registry).
pub const fn cose_identifier(algorithm: CoseAlgorithm) -> i64 {
    match algorithm {
        CoseAlgorithm::Es256 => algorithm::ES256,
        CoseAlgorithm::Es384 => algorithm::ES384,
        CoseAlgorithm::Es512 => algorithm::ES512,
        CoseAlgorithm::Rs256 => algorithm::RS256,
        CoseAlgorithm::Ps256 => algorithm::PS256,
        CoseAlgorithm::EdDsa => algorithm::EDDSA,
    }
}

pub(crate) const fn algorithm_of(identifier: i64) -> Option<CoseAlgorithm> {
    match identifier {
        algorithm::ES256 => Some(CoseAlgorithm::Es256),
        algorithm::ES384 => Some(CoseAlgorithm::Es384),
        algorithm::ES512 => Some(CoseAlgorithm::Es512),
        algorithm::RS256 => Some(CoseAlgorithm::Rs256),
        algorithm::PS256 => Some(CoseAlgorithm::Ps256),
        algorithm::EDDSA => Some(CoseAlgorithm::EdDsa),
        _ => None,
    }
}

const fn curve_of(algorithm: CoseAlgorithm) -> EcCurve {
    match algorithm {
        CoseAlgorithm::Es384 => EcCurve::P384,
        CoseAlgorithm::Es512 => EcCurve::P521,
        _ => EcCurve::P256,
    }
}

/// The COSE encoding of an EC2 P-256 key for `ES256`; for test authenticators.
#[cfg(any(test, feature = "testkit"))]
pub(crate) fn es256_key(x: &[u8], y: &[u8]) -> Value {
    Value::Map(vec![
        (
            Value::Integer(label::KEY_TYPE),
            Value::Integer(key_type::EC2),
        ),
        (
            Value::Integer(label::ALGORITHM),
            Value::Integer(i128::from(algorithm::ES256)),
        ),
        (Value::Integer(label::CURVE), Value::Integer(curve::P256)),
        (Value::Integer(label::X), Value::Bytes(x.to_vec())),
        (Value::Integer(label::Y), Value::Bytes(y.to_vec())),
    ])
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    use super::*;

    const MESSAGE: &[u8] = b"authenticator data and client data hash";

    fn es256() -> (EcdsaKeyPair, CoseKey) {
        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
        let point = pair.public_key().as_ref();
        let (x, y) = point[1..].split_at(EcCurve::P256.coordinate_len());
        let key = CoseKey::parse(&cbor::encode(&es256_key(x, y))).unwrap();
        (pair, key)
    }

    #[test]
    fn verifies_der_encoded_ecdsa_signatures() {
        let (pair, key) = es256();
        let signature = pair.sign(&SystemRandom::new(), MESSAGE).unwrap();
        assert_eq!(key.algorithm(), CoseAlgorithm::Es256);
        assert_eq!(key.verify(MESSAGE, signature.as_ref()), Ok(()));
        assert_eq!(
            key.verify(b"other", signature.as_ref())
                .map_err(|err| err.kind()),
            Err(WebAuthnErrorKind::InvalidSignature)
        );
    }

    #[test]
    fn rejects_keys_that_do_not_fit_their_algorithm() {
        let (pair, _) = es256();
        let point = pair.public_key().as_ref();
        let (x, y) = point[1..].split_at(EcCurve::P256.coordinate_len());
        let with = |key: i128, value: Value| {
            let Value::Map(entries) = es256_key(x, y) else {
                panic!("an ES256 key is a map")
            };
            Value::Map(
                entries
                    .into_iter()
                    .map(|(k, v)| {
                        if k == Value::Integer(key) {
                            (k, value.clone())
                        } else {
                            (k, v)
                        }
                    })
                    .collect(),
            )
        };
        let kind = |value: Value| CoseKey::from_value(&value).map_err(|err| err.kind());
        assert_eq!(
            kind(with(label::ALGORITHM, Value::Integer(-47))),
            Err(WebAuthnErrorKind::UnsupportedAlgorithm)
        );
        assert_eq!(
            kind(with(label::CURVE, Value::Integer(curve::P384))),
            Err(WebAuthnErrorKind::Malformed)
        );
        assert_eq!(
            kind(with(label::KEY_TYPE, Value::Integer(key_type::RSA))),
            Err(WebAuthnErrorKind::Malformed)
        );
        assert_eq!(
            kind(with(label::X, Value::Bytes(vec![0; 31]))),
            Err(WebAuthnErrorKind::Malformed)
        );
    }

    #[test]
    fn algorithm_identifiers_round_trip() {
        for algorithm in [
            CoseAlgorithm::Es256,
            CoseAlgorithm::Es384,
            CoseAlgorithm::Es512,
            CoseAlgorithm::Rs256,
            CoseAlgorithm::Ps256,
            CoseAlgorithm::EdDsa,
        ] {
            assert_eq!(algorithm_of(cose_identifier(algorithm)), Some(algorithm));
        }
    }
}
