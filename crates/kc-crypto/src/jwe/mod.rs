//! JSON Web Encryption in compact serialization (RFC 7516) with RSA-OAEP key transport.

mod content;
mod recipient;
#[cfg(test)]
mod rfc7516;
#[cfg(test)]
mod tests;

use kc_model::{ContentEncryptionAlgorithm, KeyManagementAlgorithm};
use serde::{Deserialize, Serialize};

use self::content::{Sealed, cipher};
pub use self::recipient::EncryptionKey;
use self::recipient::oaep_hash;
use crate::decryption::DecryptionKey;
use crate::encoding::{base64url, from_base64url};
use crate::error::{CryptoError, CryptoResult};
use crate::random::random_bytes;
use crate::vocabulary::jwe::{COMPRESSION, MAX_UNNAMED_KEY_ATTEMPTS, PARTS};
use crate::vocabulary::jws::{CRITICAL, SEPARATOR};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JweHeader {
    pub alg: KeyManagementAlgorithm,
    pub enc: ContentEncryptionAlgorithm,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    /// The media type of the content: `JWT` for a nested JWT.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cty: Option<String>,
}

impl JweHeader {
    /// A header for `recipient` naming its `kid`.
    #[must_use]
    pub fn new(
        alg: KeyManagementAlgorithm,
        enc: ContentEncryptionAlgorithm,
        recipient: &EncryptionKey,
    ) -> Self {
        Self {
            alg,
            enc,
            kid: recipient.kid().map(str::to_owned),
            typ: None,
            cty: None,
        }
    }

    #[must_use]
    pub fn with_cty(self, cty: impl Into<String>) -> Self {
        Self {
            cty: Some(cty.into()),
            ..self
        }
    }
}

/// `plaintext` encrypted for `recipient` as `header` says: a fresh content encryption key and
/// initialization vector, in compact serialization.
///
/// # Errors
///
/// When no randomness is available.
pub fn encrypt(
    header: &JweHeader,
    plaintext: &[u8],
    recipient: &EncryptionKey,
) -> CryptoResult<String> {
    let cipher = cipher(header.enc);
    let cek = random_bytes(cipher.key_len())?;
    let iv = random_bytes(cipher.iv_len())?;
    let protected = base64url(
        &serde_json::to_vec(header).map_err(|error| CryptoError::malformed(error.to_string()))?,
    );
    let wrapped = recipient.wrap(header.alg, &cek)?;
    let Sealed { ciphertext, tag } = cipher.seal(&cek, &iv, protected.as_bytes(), plaintext)?;
    Ok([
        protected,
        base64url(&wrapped),
        base64url(&iv),
        base64url(&ciphertext),
        base64url(&tag),
    ]
    .join(SEPARATOR))
}

/// Whether `compact` has the five parts of a JWE, not the three of a JWS.
pub fn is_jwe(compact: &str) -> bool {
    compact.split(SEPARATOR).count() == PARTS
}

/// A JWE whose content is not decrypted yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedJwe {
    header: JweHeader,
    protected: String,
    wrapped: Vec<u8>,
    iv: Vec<u8>,
    sealed: (Vec<u8>, Vec<u8>),
}

impl EncryptedJwe {
    /// Refuses anything but five parts, unknown algorithms, critical header extensions and
    /// compressed content.
    ///
    /// # Errors
    ///
    /// `Malformed` for such input.
    pub fn parse(compact: &str) -> CryptoResult<Self> {
        let parts: Vec<&str> = compact.split(SEPARATOR).collect();
        let [protected, wrapped, iv, ciphertext, tag] = parts.as_slice() else {
            return Err(CryptoError::malformed("a JWE has exactly five parts"));
        };
        let raw: serde_json::Value = serde_json::from_slice(&from_base64url(protected)?)
            .map_err(|error| CryptoError::malformed(format!("invalid header: {error}")))?;
        if raw.get(CRITICAL).is_some() || raw.get(COMPRESSION).is_some() {
            return Err(CryptoError::malformed(
                "critical header extensions and compression are not supported",
            ));
        }
        Ok(Self {
            header: serde_json::from_value(raw)
                .map_err(|error| CryptoError::malformed(format!("invalid header: {error}")))?,
            protected: (*protected).to_owned(),
            wrapped: from_base64url(wrapped)?,
            iv: from_base64url(iv)?,
            sealed: (from_base64url(ciphertext)?, from_base64url(tag)?),
        })
    }

    pub fn header(&self) -> &JweHeader {
        &self.header
    }

    /// The plaintext, when one of `keys` decrypts it: the key the header names by `kid`, or
    /// without one the first [`MAX_UNNAMED_KEY_ATTEMPTS`] in turn, so content sent by anyone
    /// costs a bounded number of private key operations.
    ///
    /// # Errors
    ///
    /// `InvalidKey` when no key decrypts it, or its content was changed.
    pub fn decrypt(&self, keys: &[DecryptionKey]) -> CryptoResult<Vec<u8>> {
        let named = self.header.kid.as_deref();
        let attempts = named.map_or(MAX_UNNAMED_KEY_ATTEMPTS, |_| keys.len());
        keys.iter()
            .filter(|key| named.is_none_or(|kid| key.kid() == kid))
            .take(attempts)
            .find_map(|key| self.decrypt_with(key))
            .ok_or_else(|| CryptoError::invalid_key("the JWE does not decrypt"))
    }

    fn decrypt_with(&self, key: &DecryptionKey) -> Option<Vec<u8>> {
        let cipher = cipher(self.header.enc);
        let cek = key
            .decrypt(oaep_hash(self.header.alg), &self.wrapped)
            .filter(|cek| cek.len() == cipher.key_len())?;
        if self.iv.len() != cipher.iv_len() {
            return None;
        }
        let (ciphertext, tag) = &self.sealed;
        cipher.open(
            &cek,
            &self.iv,
            self.protected.as_bytes(),
            &Sealed {
                ciphertext: ciphertext.clone(),
                tag: tag.clone(),
            },
        )
    }
}
