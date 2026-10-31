use std::fmt;

use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
use aws_lc_rs::hmac;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{
    self, EcdsaKeyPair, EcdsaSigningAlgorithm, Ed25519KeyPair, KeyPair, RsaEncoding, RsaKeyPair,
    UnparsedPublicKey,
};
use kc_model::{
    EncryptionAlgorithm, KeyAlgorithm, KeyMaterial, KeyStatus, RealmContext, RealmKey,
    RealmKeyAlgorithm, RealmKeyId, Secret, Timestamp, X509Certificate,
};

use crate::encoding::{base64url, from_base64url};
use crate::error::{CryptoError, CryptoResult};
use crate::jwk::{
    EcCurve, Jwk, JwkAlgorithm, JwkParams, OkpCurve, ec_verification, rsa_parameters,
};
use crate::jws::VerificationKey;
use crate::random::{random_bytes, random_token};
use crate::vocabulary::jwk::SIGNATURE_USE;
use crate::x509::{Certificate, CertificateChain, self_signed};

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
                let (x, y) = point
                    .get(1..)
                    .unwrap_or_default()
                    .split_at(curve.coordinate_len());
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

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("kid", &self.kid)
            .field("algorithm", &self.algorithm)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// A new realm key with fresh key material. Asymmetric keys get their RFC 7638 thumbprint as
/// `kid` and a self-signed certificate naming the `kid`, valid from `created_at`; RSA-OAEP
/// keys are RSA keys of 2048 bits.
pub fn generate_key(
    id: RealmKeyId,
    realm: RealmContext,
    algorithm: impl Into<RealmKeyAlgorithm>,
    created_at: Timestamp,
) -> CryptoResult<RealmKey> {
    let algorithm = algorithm.into();
    let (signing, material) = match algorithm {
        RealmKeyAlgorithm::Signing(signing) => (signing, generate_material(signing)?),
        RealmKeyAlgorithm::Encryption(EncryptionAlgorithm::RsaOaep) => (
            ENCRYPTION_CERTIFICATE_ALGORITHM,
            rsa_pkcs8(KeySize::Rsa2048)
                .map(|der| KeyMaterial::Pkcs8(Secret::new(base64url(&der))))?,
        ),
    };
    match material {
        material @ KeyMaterial::Symmetric(_) => {
            let kid = random_token(SYMMETRIC_KID_BYTES)?;
            Ok(RealmKey::new(
                id,
                realm,
                kid.expose(),
                algorithm,
                material,
                created_at,
            ))
        }
        KeyMaterial::Pkcs8(encoded) => {
            let der = from_base64url(encoded.expose())?;
            let kid = load_pkcs8(signing, &der)?
                .public_params()
                .map(thumbprint)
                .ok_or_else(|| CryptoError::internal("asymmetric key without public key"))?;
            let certificate = self_signed(&der, signing, &kid, created_at)?;
            Ok(RealmKey::new(
                id,
                realm,
                kid,
                algorithm,
                KeyMaterial::Pkcs8(encoded),
                created_at,
            )
            .with_certificate(X509Certificate::new(certificate.to_base64())))
        }
    }
}

pub(crate) fn thumbprint(params: JwkParams) -> String {
    Jwk {
        params,
        kid: None,
        alg: None,
        usage: None,
        x5c: None,
    }
    .thumbprint()
}

fn generate_material(algorithm: KeyAlgorithm) -> CryptoResult<KeyMaterial> {
    let failed = |_| CryptoError::internal("key generation failed");
    let pkcs8 = |der: &[u8]| KeyMaterial::Pkcs8(Secret::new(base64url(der)));
    match algorithm {
        KeyAlgorithm::Rs256 | KeyAlgorithm::Ps256 => {
            rsa_pkcs8(KeySize::Rsa2048).map(|der| pkcs8(&der))
        }
        KeyAlgorithm::Rs384 | KeyAlgorithm::Ps384 => {
            rsa_pkcs8(KeySize::Rsa3072).map(|der| pkcs8(&der))
        }
        KeyAlgorithm::Rs512 | KeyAlgorithm::Ps512 => {
            rsa_pkcs8(KeySize::Rsa4096).map(|der| pkcs8(&der))
        }
        KeyAlgorithm::Es256 | KeyAlgorithm::Es384 | KeyAlgorithm::Es512 => {
            EcdsaKeyPair::generate(ecdsa_signing(algorithm)?.0)
                .and_then(|pair| pair.to_pkcs8v1())
                .map(|document| pkcs8(document.as_ref()))
                .map_err(failed)
        }
        KeyAlgorithm::EdDsa => Ed25519KeyPair::generate()
            .and_then(|pair| pair.to_pkcs8())
            .map(|document| pkcs8(document.as_ref()))
            .map_err(failed),
        KeyAlgorithm::Hs256 | KeyAlgorithm::Hs384 | KeyAlgorithm::Hs512 => {
            random_bytes(hmac_algorithm(algorithm).digest_algorithm().output_len())
                .map(|bytes| KeyMaterial::Symmetric(Secret::new(base64url(&bytes))))
        }
    }
}

fn rsa_pkcs8(size: KeySize) -> CryptoResult<Vec<u8>> {
    RsaKeyPair::generate(size)
        .and_then(|pair| AsDer::<Pkcs8V1Der<'static>>::as_der(&pair))
        .map(|der| der.as_ref().to_vec())
        .map_err(|_| CryptoError::internal("RSA key generation failed"))
}

pub(crate) fn load_pkcs8(algorithm: KeyAlgorithm, der: &[u8]) -> CryptoResult<PrivateKey> {
    let rejected = |e: aws_lc_rs::error::KeyRejected| {
        CryptoError::invalid_key(format!("invalid private key: {e}"))
    };
    match algorithm {
        KeyAlgorithm::Es256 | KeyAlgorithm::Es384 | KeyAlgorithm::Es512 => {
            let (signing, curve) = ecdsa_signing(algorithm)?;
            EcdsaKeyPair::from_pkcs8(signing, der)
                .map(|pair| PrivateKey::Ecdsa(pair, curve))
                .map_err(rejected)
        }
        KeyAlgorithm::EdDsa => Ed25519KeyPair::from_pkcs8(der)
            .map(PrivateKey::Ed25519)
            .map_err(rejected),
        _ => RsaKeyPair::from_pkcs8(der)
            .map(PrivateKey::Rsa)
            .map_err(rejected),
    }
}

fn ecdsa_signing(
    algorithm: KeyAlgorithm,
) -> CryptoResult<(&'static EcdsaSigningAlgorithm, EcCurve)> {
    match algorithm {
        KeyAlgorithm::Es256 => Ok((&signature::ECDSA_P256_SHA256_FIXED_SIGNING, EcCurve::P256)),
        KeyAlgorithm::Es384 => Ok((&signature::ECDSA_P384_SHA384_FIXED_SIGNING, EcCurve::P384)),
        KeyAlgorithm::Es512 => Ok((&signature::ECDSA_P521_SHA512_FIXED_SIGNING, EcCurve::P521)),
        _ => Err(CryptoError::algorithm_mismatch("not an ECDSA algorithm")),
    }
}

fn rsa_encoding(algorithm: KeyAlgorithm) -> CryptoResult<&'static dyn RsaEncoding> {
    match algorithm {
        KeyAlgorithm::Rs256 => Ok(&signature::RSA_PKCS1_SHA256),
        KeyAlgorithm::Rs384 => Ok(&signature::RSA_PKCS1_SHA384),
        KeyAlgorithm::Rs512 => Ok(&signature::RSA_PKCS1_SHA512),
        KeyAlgorithm::Ps256 => Ok(&signature::RSA_PSS_SHA256),
        KeyAlgorithm::Ps384 => Ok(&signature::RSA_PSS_SHA384),
        KeyAlgorithm::Ps512 => Ok(&signature::RSA_PSS_SHA512),
        _ => Err(CryptoError::algorithm_mismatch("not an RSA algorithm")),
    }
}

pub(crate) fn hmac_algorithm(algorithm: KeyAlgorithm) -> hmac::Algorithm {
    match algorithm {
        KeyAlgorithm::Hs384 => hmac::HMAC_SHA384,
        KeyAlgorithm::Hs512 => hmac::HMAC_SHA512,
        _ => hmac::HMAC_SHA256,
    }
}
