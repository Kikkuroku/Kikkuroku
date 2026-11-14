use aws_lc_rs::hmac;
use aws_lc_rs::signature::{self, KeyPair, UnparsedPublicKey};
use kc_model::{KeyAlgorithm, X509Certificate};

use crate::encoding::base64url;
use crate::error::{CryptoError, CryptoResult};
use crate::jwk::{JwkParams, OkpCurve, ec_verification, rsa_parameters};
use crate::jws::VerificationKey;
use crate::x509::Certificate;

use super::{PrivateKey, SigningKey};

impl PrivateKey {
    pub(crate) fn public_params(&self) -> Option<JwkParams> {
        match self {
            PrivateKey::Rsa(pair) => Some(JwkParams::Rsa {
                n: base64url(
                    pair.public_key()
                        .modulus()
                        .big_endian_without_leading_zero(),
                ),
                e: base64url(
                    pair.public_key()
                        .exponent()
                        .big_endian_without_leading_zero(),
                ),
            }),
            PrivateKey::Ecdsa(pair, curve) => {
                let point = pair.public_key().as_ref();
                let (x, y) = point.get(1..)?.split_at_checked(curve.coordinate_len())?;
                Some(JwkParams::Ec {
                    crv: *curve,
                    x: base64url(x),
                    y: base64url(y),
                })
            }
            PrivateKey::Ed25519(pair) => Some(JwkParams::Okp {
                crv: OkpCurve::Ed25519,
                x: base64url(pair.public_key().as_ref()),
            }),
            PrivateKey::Hmac(_) => None,
        }
    }
}

/// `certificate` parsed, failing unless it holds the public key of `private`.
pub(crate) fn certificate_of(
    private: &PrivateKey,
    certificate: &X509Certificate,
) -> CryptoResult<Certificate> {
    let mismatch = || CryptoError::invalid_key("the certificate holds another key");
    let parsed = Certificate::from_base64(certificate.as_str())
        .map_err(|_| CryptoError::invalid_key("the certificate does not parse"))?;
    let held = parsed.public_jwk().map_err(|_| mismatch())?.params;
    private
        .public_params()
        .filter(|params| params.same_key(&held))
        .map(|_| parsed)
        .ok_or_else(mismatch)
}

impl VerificationKey for SigningKey {
    fn verify_signature(
        &self,
        algorithm: KeyAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> CryptoResult<()> {
        if algorithm != self.algorithm {
            return Err(CryptoError::algorithm_mismatch(
                "the token names another algorithm than the key",
            ));
        }
        let verified = match &self.private {
            PrivateKey::Rsa(pair) => rsa_parameters(algorithm).map(|params| {
                UnparsedPublicKey::new(params, pair.public_key().as_ref())
                    .verify(message, signature)
            })?,
            PrivateKey::Ecdsa(pair, curve) => {
                ec_verification(*curve, algorithm).map(|verification| {
                    UnparsedPublicKey::new(verification, pair.public_key().as_ref())
                        .verify(message, signature)
                })?
            }
            PrivateKey::Ed25519(pair) => {
                UnparsedPublicKey::new(&signature::ED25519, pair.public_key().as_ref())
                    .verify(message, signature)
            }
            PrivateKey::Hmac(key) => hmac::verify(key, message, signature),
        };
        verified.map_err(|_| CryptoError::invalid_signature())
    }
}
