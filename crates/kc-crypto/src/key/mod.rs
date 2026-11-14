mod generation;
mod private;

use std::fmt;

use aws_lc_rs::hmac;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, Ed25519KeyPair, RsaKeyPair};
use kc_model::{KeyAlgorithm, KeyMaterial, KeyStatus, RealmKey};

use crate::encoding::from_base64url;
use crate::error::{CryptoError, CryptoResult};
use crate::jwk::{EcCurve, Jwk, JwkAlgorithm};
use crate::vocabulary::jwk::SIGNATURE_USE;
use crate::x509::{Certificate, CertificateChain};

pub use self::generation::generate_key;
use self::generation::rsa_encoding;
pub(crate) use self::generation::{hmac_algorithm, load_pkcs8, thumbprint};
pub(crate) use self::private::certificate_of;

pub(crate) const SYMMETRIC_KID_BYTES: usize = 16;

/// What the self-signed certificates of RSA-OAEP keys are signed with, by the key itself.
pub(crate) const ENCRYPTION_CERTIFICATE_ALGORITHM: KeyAlgorithm = KeyAlgorithm::Rs256;

/// A realm key parsed for use. Loading is comparatively expensive: keep loaded keys around
/// (see [`KeyRing`](crate::KeyRing)).
pub struct SigningKey {
    kid: String,
    algorithm: KeyAlgorithm,
    status: KeyStatus,
    private: PrivateKey,
    certificate: Option<Certificate>,
}

pub(crate) enum PrivateKey {
    Rsa(RsaKeyPair),
    Ecdsa(EcdsaKeyPair, EcCurve),
    Ed25519(Ed25519KeyPair),
    Hmac(Box<hmac::Key>),
}

impl SigningKey {
    /// Fails for material that does not fit the algorithm and for a certificate of another key.
    pub fn load(key: &RealmKey) -> CryptoResult<Self> {
        let algorithm = key
            .algorithm
            .signing()
            .ok_or_else(|| CryptoError::invalid_key("not a signing key"))?;
        let private = match (&key.material, algorithm) {
            (KeyMaterial::Symmetric(secret), algorithm) if algorithm.is_symmetric() => {
                from_base64url(secret.expose()).map(|bytes| {
                    PrivateKey::Hmac(Box::new(hmac::Key::new(hmac_algorithm(algorithm), &bytes)))
                })
            }
            (KeyMaterial::Pkcs8(der), algorithm) if !algorithm.is_symmetric() => {
                from_base64url(der.expose()).and_then(|der| load_pkcs8(algorithm, &der))
            }
            _ => Err(CryptoError::invalid_key(
                "the key material does not fit the algorithm",
            )),
        }?;
        let certificate = key
            .certificate
            .as_ref()
            .map(|certificate| certificate_of(&private, certificate))
            .transpose()?;
        Ok(Self {
            kid: key.kid.clone(),
            algorithm,
            status: key.status,
            private,
            certificate,
        })
    }

    /// A key the realm got from elsewhere, e.g. one an identity provider issued it to sign
    /// client secrets with: `pkcs8` holds the private key for `algorithm`, `kid` names it.
    pub fn imported(
        kid: impl Into<String>,
        algorithm: KeyAlgorithm,
        pkcs8: &[u8],
    ) -> CryptoResult<Self> {
        if algorithm.is_symmetric() {
            return Err(CryptoError::invalid_key(
                "imported keys are asymmetric private keys",
            ));
        }
        Ok(Self {
            kid: kid.into(),
            algorithm,
            status: KeyStatus::Active,
            private: load_pkcs8(algorithm, pkcs8)?,
            certificate: None,
        })
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }

    pub fn algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }

    pub fn status(&self) -> KeyStatus {
        self.status
    }

    pub fn certificate(&self) -> Option<&Certificate> {
        self.certificate.as_ref()
    }

    pub fn sign(&self, message: &[u8]) -> CryptoResult<Vec<u8>> {
        let failed = |_| CryptoError::internal("signing failed");
        match &self.private {
            PrivateKey::Rsa(pair) => {
                let mut signature = vec![0; pair.public_modulus_len()];
                pair.sign(
                    rsa_encoding(self.algorithm)?,
                    &SystemRandom::new(),
                    message,
                    &mut signature,
                )
                .map_err(failed)?;
                Ok(signature)
            }
            PrivateKey::Ecdsa(pair, _) => pair
                .sign(&SystemRandom::new(), message)
                .map(|s| s.as_ref().to_vec())
                .map_err(failed),
            PrivateKey::Ed25519(pair) => Ok(pair.sign(message).as_ref().to_vec()),
            PrivateKey::Hmac(key) => Ok(hmac::sign(key, message).as_ref().to_vec()),
        }
    }

    /// The public key with its certificate as `x5c`, or `None` for symmetric keys.
    pub fn public_jwk(&self) -> Option<Jwk> {
        self.private.public_params().map(|params| Jwk {
            params,
            kid: Some(self.kid.clone()),
            alg: Some(JwkAlgorithm::Signature(self.algorithm)),
            usage: Some(SIGNATURE_USE.to_owned()),
            x5c: self
                .certificate
                .clone()
                .map(|certificate| CertificateChain::new(certificate, Vec::new())),
        })
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("kid", &self.kid)
            .field("algorithm", &self.algorithm)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}
