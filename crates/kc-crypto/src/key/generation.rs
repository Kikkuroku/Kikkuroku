use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
use aws_lc_rs::hmac;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{
    self, EcdsaKeyPair, EcdsaSigningAlgorithm, Ed25519KeyPair, RsaEncoding, RsaKeyPair,
};
use kc_model::{
    EncryptionAlgorithm, KeyAlgorithm, KeyMaterial, RealmContext, RealmKey, RealmKeyAlgorithm,
    RealmKeyId, Secret, Timestamp, X509Certificate,
};

use crate::encoding::{base64url, from_base64url};
use crate::error::{CryptoError, CryptoResult};
use crate::jwk::{EcCurve, Jwk, JwkParams};
use crate::random::{random_bytes, random_token};
use crate::x509::self_signed;

use super::{ENCRYPTION_CERTIFICATE_ALGORITHM, PrivateKey, SYMMETRIC_KID_BYTES};

/// A new realm key with fresh key material. Asymmetric keys get their RFC 7638 thumbprint as
/// `kid` and a self-signed certificate naming the `kid`, valid from `created_at`; RSA-OAEP
/// keys are RSA keys of 3072 bits.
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
            rsa_pkcs8(KeySize::Rsa3072)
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
        KeyAlgorithm::Rs256 | KeyAlgorithm::Ps256 | KeyAlgorithm::Rs384 | KeyAlgorithm::Ps384 => {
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

pub(super) fn rsa_encoding(algorithm: KeyAlgorithm) -> CryptoResult<&'static dyn RsaEncoding> {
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
