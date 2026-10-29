use std::fmt;

use aws_lc_rs::rsa::{
    OAEP_SHA1_MGF1SHA1, OAEP_SHA256_MGF1SHA256, OAEP_SHA384_MGF1SHA384, OAEP_SHA512_MGF1SHA512,
    OaepAlgorithm, OaepPrivateDecryptingKey, PrivateDecryptingKey,
};
use kc_model::{EncryptionAlgorithm, KeyMaterial, KeyStatus, RealmKey, RealmKeyAlgorithm};

use crate::encoding::from_base64url;
use crate::error::{CryptoError, CryptoResult};
use crate::jwk::Jwk;
use crate::key::{ENCRYPTION_CERTIFICATE_ALGORITHM, certificate_of, load_pkcs8};
use crate::vocabulary::jwk::ENCRYPTION_USE;
use crate::x509::Certificate;

/// The hash of RSA-OAEP's digest and of its mask generation function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OaepHash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl OaepHash {
    const fn algorithm(self) -> &'static OaepAlgorithm {
        match self {
            Self::Sha1 => &OAEP_SHA1_MGF1SHA1,
            Self::Sha256 => &OAEP_SHA256_MGF1SHA256,
            Self::Sha384 => &OAEP_SHA384_MGF1SHA384,
            Self::Sha512 => &OAEP_SHA512_MGF1SHA512,
        }
    }
}

/// An RSA private key content is encrypted for with RSA-OAEP: a realm's encryption key, or a
/// key given as PKCS #8.
pub struct DecryptionKey {
    kid: String,
    status: KeyStatus,
    key: OaepPrivateDecryptingKey,
    certificate: Option<Certificate>,
}

impl DecryptionKey {
    /// Fails for keys other than RSA-OAEP keys with RSA material, and for a certificate of
    /// another key.
    pub fn load(key: &RealmKey) -> CryptoResult<Self> {
        let (RealmKeyAlgorithm::Encryption(EncryptionAlgorithm::RsaOaep), KeyMaterial::Pkcs8(der)) =
            (key.algorithm, &key.material)
        else {
            return Err(CryptoError::invalid_key("not an RSA-OAEP key"));
        };
        let der = from_base64url(der.expose())?;
        let certificate = match &key.certificate {
            Some(certificate) => Some(certificate_of(
                &load_pkcs8(ENCRYPTION_CERTIFICATE_ALGORITHM, &der)?,
                certificate,
            )?),
            None => None,
        };
        Ok(Self {
            kid: key.kid.clone(),
            status: key.status,
            key: oaep(&der)?,
            certificate,
        })
    }

    /// The RSA key in the PKCS #8 DER `pkcs8`, active and named by no `kid`.
    pub fn from_pkcs8(pkcs8: &[u8]) -> CryptoResult<Self> {
        Ok(Self {
            kid: String::new(),
            status: KeyStatus::Active,
            key: oaep(pkcs8)?,
            certificate: None,
        })
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }

    pub fn status(&self) -> KeyStatus {
        self.status
    }

    pub fn certificate(&self) -> Option<&Certificate> {
        self.certificate.as_ref()
    }

    /// The public key of the certificate, named by the `kid` for encryption; `None` without a
    /// certificate.
    pub fn public_jwk(&self) -> Option<Jwk> {
        let jwk = self.certificate.as_ref()?.public_jwk().ok()?;
        Some(Jwk {
            kid: Some(self.kid.clone()),
            usage: Some(ENCRYPTION_USE.to_owned()),
            ..jwk
        })
    }

    /// `ciphertext` decrypted with RSA-OAEP of `hash`; `None` when it does not decrypt.
    pub fn decrypt(&self, hash: OaepHash, ciphertext: &[u8]) -> Option<Vec<u8>> {
        let mut buffer = vec![0; self.key.min_output_size()];
        self.key
            .decrypt(hash.algorithm(), ciphertext, &mut buffer, None)
            .ok()
            .map(|plaintext| plaintext.to_vec())
    }
}

impl fmt::Debug for DecryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptionKey")
            .field("kid", &self.kid)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

fn oaep(pkcs8: &[u8]) -> CryptoResult<OaepPrivateDecryptingKey> {
    PrivateDecryptingKey::from_pkcs8(pkcs8)
        .ok()
        .and_then(|key| OaepPrivateDecryptingKey::new(key).ok())
        .ok_or_else(|| CryptoError::invalid_key("not an RSA private key"))
}
