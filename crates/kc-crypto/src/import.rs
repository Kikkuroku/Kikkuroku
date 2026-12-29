//! Realm keys made elsewhere.

use std::fmt;

use kc_model::{
    EncryptionAlgorithm, KeyAlgorithm, KeyMaterial, RealmContext, RealmKey, RealmKeyAlgorithm,
    RealmKeyId, Secret, Timestamp, X509Certificate,
};
use zeroize::Zeroizing;

use crate::decryption::DecryptionKey;
use crate::encoding::base64url;
use crate::error::{CryptoError, CryptoResult};
use crate::key::{
    ENCRYPTION_CERTIFICATE_ALGORITHM, SYMMETRIC_KID_BYTES, SigningKey, certificate_of,
    hmac_algorithm, load_pkcs8, thumbprint,
};
use crate::random::random_token;
use crate::x509::{Certificate, self_signed};

/// The private part of a key made elsewhere.
pub enum ImportedMaterial {
    /// An asymmetric key's PKCS #8 private key, with the certificate of its public key when one
    /// was issued.
    Private {
        pkcs8: Zeroizing<Vec<u8>>,
        certificate: Option<Certificate>,
    },
    /// An HMAC key's secret.
    Secret(Zeroizing<Vec<u8>>),
}

impl fmt::Debug for ImportedMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Private { certificate, .. } => f
                .debug_struct("Private")
                .field("certified", &certificate.is_some())
                .finish_non_exhaustive(),
            Self::Secret(_) => f.debug_tuple("Secret").finish_non_exhaustive(),
        }
    }
}

/// `material` as the realm key `id` of `algorithm`. An asymmetric key is named by the RFC 7638
/// thumbprint of its public key and keeps the certificate it came with, or gets a self-signed
/// one; an HMAC key gets a random name and needs at least as many bytes as its hash puts out.
/// CPU-bound for RSA keys.
///
/// # Errors
///
/// `InvalidKey` when the material does not fit the algorithm, does not parse, is too short, or
/// comes with a certificate of another key.
pub fn import_key(
    id: RealmKeyId,
    realm: RealmContext,
    algorithm: RealmKeyAlgorithm,
    material: ImportedMaterial,
    created_at: Timestamp,
) -> CryptoResult<RealmKey> {
    let signing = match algorithm {
        RealmKeyAlgorithm::Signing(signing) => signing,
        RealmKeyAlgorithm::Encryption(EncryptionAlgorithm::RsaOaep) => {
            ENCRYPTION_CERTIFICATE_ALGORITHM
        }
    };
    let key = match material {
        ImportedMaterial::Secret(secret) if signing.is_symmetric() => {
            if secret.len() < hash_len(signing) {
                return Err(CryptoError::invalid_key(format!(
                    "the secret has fewer than the {} bytes its hash puts out",
                    hash_len(signing)
                )));
            }
            RealmKey::new(
                id,
                realm,
                random_token(SYMMETRIC_KID_BYTES)?.expose(),
                algorithm,
                KeyMaterial::Symmetric(Secret::new(base64url(&secret))),
                created_at,
            )
        }
        ImportedMaterial::Private { pkcs8, certificate } if !signing.is_symmetric() => {
            let private = load_pkcs8(signing, &pkcs8)?;
            let kid = private
                .public_params()
                .map(thumbprint)
                .ok_or_else(|| CryptoError::invalid_key("the private key holds no public key"))?;
            let certificate = match certificate {
                Some(certificate) => {
                    certificate_of(&private, &X509Certificate::new(certificate.to_base64()))?
                }
                None => self_signed(&pkcs8, signing, &kid, created_at)?,
            };
            RealmKey::new(
                id,
                realm,
                kid,
                algorithm,
                KeyMaterial::Pkcs8(Secret::new(base64url(&pkcs8))),
                created_at,
            )
            .with_certificate(X509Certificate::new(certificate.to_base64()))
        }
        _ => {
            return Err(CryptoError::invalid_key(
                "the key material does not fit the algorithm",
            ));
        }
    };
    loads(&key).map(|()| key)
}

/// Whether `key` loads as realm keys of its algorithm are loaded for use.
fn loads(key: &RealmKey) -> CryptoResult<()> {
    match key.algorithm {
        RealmKeyAlgorithm::Signing(_) => SigningKey::load(key).map(drop),
        RealmKeyAlgorithm::Encryption(_) => DecryptionKey::load(key).map(drop),
    }
}

/// The bytes an HMAC algorithm's hash puts out.
fn hash_len(algorithm: KeyAlgorithm) -> usize {
    hmac_algorithm(algorithm).digest_algorithm().output_len()
}

#[cfg(test)]
mod tests {
    use kc_model::{RealmId, TenantContext, TenantId, Timestamp};

    use super::*;
    use crate::encoding::from_base64url;
    use crate::error::CryptoErrorKind;
    use crate::generate_key;

    fn realm() -> RealmContext {
        TenantContext::new(TenantId::generate()).realm(RealmId::generate())
    }

    /// A key generated here, with its PKCS #8 private key and certificate.
    fn generated(algorithm: impl Into<RealmKeyAlgorithm>) -> (RealmKey, Vec<u8>, Certificate) {
        let key =
            generate_key(RealmKeyId::generate(), realm(), algorithm, Timestamp::now()).unwrap();
        let KeyMaterial::Pkcs8(der) = &key.material else {
            panic!("an asymmetric key");
        };
        let pkcs8 = from_base64url(der.expose()).unwrap();
        let certificate =
            Certificate::from_base64(key.certificate.as_ref().unwrap().as_str()).unwrap();
        (key, pkcs8, certificate)
    }

    fn imported(
        algorithm: impl Into<RealmKeyAlgorithm>,
        material: ImportedMaterial,
    ) -> CryptoResult<RealmKey> {
        import_key(
            RealmKeyId::generate(),
            realm(),
            algorithm.into(),
            material,
            Timestamp::now(),
        )
    }

    fn private(pkcs8: &[u8], certificate: Option<Certificate>) -> ImportedMaterial {
        ImportedMaterial::Private {
            pkcs8: Zeroizing::new(pkcs8.to_vec()),
            certificate,
        }
    }

    fn refused(result: CryptoResult<RealmKey>) -> CryptoErrorKind {
        result.unwrap_err().kind()
    }

    #[test]
    fn asymmetric_keys_keep_their_name_and_certificate() {
        let (original, pkcs8, certificate) = generated(KeyAlgorithm::Es256);
        let certified = imported(KeyAlgorithm::Es256, private(&pkcs8, Some(certificate))).unwrap();
        assert_eq!(certified.kid, original.kid);
        assert_eq!(certified.certificate, original.certificate);
        let uncertified = imported(KeyAlgorithm::Es256, private(&pkcs8, None)).unwrap();
        assert_eq!(uncertified.kid, original.kid);
        assert!(uncertified.certificate.is_some(), "a self-signed one");

        let (_, _, other) = generated(KeyAlgorithm::Es256);
        assert_eq!(
            refused(imported(KeyAlgorithm::Es256, private(&pkcs8, Some(other)))),
            CryptoErrorKind::InvalidKey,
            "another key's certificate"
        );
        assert_eq!(
            refused(imported(KeyAlgorithm::Es384, private(&pkcs8, None))),
            CryptoErrorKind::InvalidKey,
            "another curve"
        );
        assert_eq!(
            refused(imported(KeyAlgorithm::Rs256, private(&pkcs8, None))),
            CryptoErrorKind::InvalidKey,
            "not an RSA key"
        );
    }

    #[test]
    fn encryption_keys_are_rsa_keys() {
        let (_, pkcs8, _) = generated(EncryptionAlgorithm::RsaOaep);
        let key = imported(EncryptionAlgorithm::RsaOaep, private(&pkcs8, None)).unwrap();
        assert!(DecryptionKey::load(&key).is_ok());
        let (_, ec, _) = generated(KeyAlgorithm::Es256);
        assert!(imported(EncryptionAlgorithm::RsaOaep, private(&ec, None)).is_err());
    }

    #[test]
    fn hmac_secrets_are_as_long_as_their_hash() {
        let secret = |len: usize| ImportedMaterial::Secret(Zeroizing::new(vec![7; len]));
        assert!(imported(KeyAlgorithm::Hs512, secret(64)).is_ok());
        assert_eq!(
            refused(imported(KeyAlgorithm::Hs512, secret(63))),
            CryptoErrorKind::InvalidKey
        );
        assert!(imported(KeyAlgorithm::Hs256, secret(32)).is_ok());
        assert_eq!(
            refused(imported(KeyAlgorithm::Rs256, secret(256))),
            CryptoErrorKind::InvalidKey,
            "a secret for an asymmetric algorithm"
        );
        let (_, pkcs8, _) = generated(KeyAlgorithm::Es256);
        assert_eq!(
            refused(imported(KeyAlgorithm::Hs256, private(&pkcs8, None))),
            CryptoErrorKind::InvalidKey,
            "a private key for an HMAC algorithm"
        );
    }
}
