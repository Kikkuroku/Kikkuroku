//! RSA-OAEP key transport of content encryption keys (RFC 7518 section 4.3).

use std::fmt;

use aws_lc_rs::rsa::{
    OAEP_SHA1_MGF1SHA1, OAEP_SHA256_MGF1SHA256, OaepAlgorithm, OaepPublicEncryptingKey,
    PublicEncryptingKey, PublicKeyComponents,
};
use kc_model::KeyManagementAlgorithm;

use crate::decryption::OaepHash;
use crate::encoding::from_base64url;
use crate::error::{CryptoError, CryptoResult};
use crate::jwk::{Jwk, JwkParams};

/// The fewest bits of an RSA key content is encrypted for (RFC 7518 section 4.3).
const MIN_RSA_BITS: usize = 2048;

/// An RSA public key content encryption keys are encrypted for, as a JWK names it.
pub struct EncryptionKey {
    kid: Option<String>,
    key: OaepPublicEncryptingKey,
}

impl EncryptionKey {
    /// The RSA key of `jwk`, of at least 2048 bits.
    ///
    /// # Errors
    ///
    /// `InvalidKey` for other keys.
    pub fn from_jwk(jwk: &Jwk) -> CryptoResult<Self> {
        let JwkParams::Rsa { n, e } = &jwk.params else {
            return Err(CryptoError::invalid_key("not an RSA key"));
        };
        let (n, e) = (from_base64url(n)?, from_base64url(e)?);
        let public: PublicEncryptingKey = PublicKeyComponents {
            n: n.as_slice(),
            e: e.as_slice(),
        }
        .try_into()
        .map_err(|_| CryptoError::invalid_key("the RSA key is unusable"))?;
        if public.key_size_bits() < MIN_RSA_BITS {
            return Err(CryptoError::invalid_key(format!(
                "an RSA key content is encrypted for has at least {MIN_RSA_BITS} bits"
            )));
        }
        Ok(Self {
            kid: jwk.kid.clone(),
            key: OaepPublicEncryptingKey::new(public)
                .map_err(|_| CryptoError::invalid_key("the RSA key is unusable"))?,
        })
    }

    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    /// `cek` encrypted with `algorithm`.
    pub(super) fn wrap(
        &self,
        algorithm: KeyManagementAlgorithm,
        cek: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        let mut wrapped = vec![0; self.key.ciphertext_size()];
        let len = self
            .key
            .encrypt(oaep(algorithm), cek, &mut wrapped, None)
            .map_err(|_| CryptoError::internal("key encryption failed"))?
            .len();
        wrapped.truncate(len);
        Ok(wrapped)
    }
}

impl fmt::Debug for EncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptionKey")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

fn oaep(algorithm: KeyManagementAlgorithm) -> &'static OaepAlgorithm {
    match algorithm {
        KeyManagementAlgorithm::RsaOaep => &OAEP_SHA1_MGF1SHA1,
        KeyManagementAlgorithm::RsaOaep256 => &OAEP_SHA256_MGF1SHA256,
    }
}

/// The hash a decryption key unwraps keys of `algorithm` with.
pub(super) const fn oaep_hash(algorithm: KeyManagementAlgorithm) -> OaepHash {
    match algorithm {
        KeyManagementAlgorithm::RsaOaep => OaepHash::Sha1,
        KeyManagementAlgorithm::RsaOaep256 => OaepHash::Sha256,
    }
}
