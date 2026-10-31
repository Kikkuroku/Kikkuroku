use aws_lc_rs::signature::{
    self, RsaParameters, RsaPublicKeyComponents, UnparsedPublicKey, VerificationAlgorithm,
};
use kc_model::KeyAlgorithm;

use super::{EcCurve, Jwk, JwkAlgorithm, JwkParams};
use crate::encoding::from_base64url;
use crate::error::{CryptoError, CryptoResult};
use crate::jws::VerificationKey;
use crate::vocabulary::jwk::UNCOMPRESSED_POINT;

impl VerificationKey for Jwk {
    fn verify_signature(
        &self,
        algorithm: KeyAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> CryptoResult<()> {
        if self
            .alg
            .is_some_and(|alg| alg != JwkAlgorithm::Signature(algorithm))
        {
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
