//! Authenticated encryption of values kept at rest (AES-256-GCM-SIV, RFC 8452), each value under
//! a fresh random nonce. GCM-SIV keeps a repeated nonce from revealing more than that two
//! values were equal.

use std::fmt;

use aws_lc_rs::aead::{AES_256_GCM_SIV, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use zeroize::Zeroizing;

use crate::error::{CryptoError, CryptoResult};
use crate::random::random_bytes;

/// The length of a sealing key in bytes.
pub const SEALING_KEY_LEN: usize = 32;

/// A key sealing values: bound to the additional data given with each, which opening has to
/// repeat.
pub struct SealingKey(RandomizedNonceKey);

impl SealingKey {
    /// A new random key, with its bytes for wrapping it.
    ///
    /// # Errors
    ///
    /// When no randomness is available.
    pub fn generate() -> CryptoResult<(Self, Zeroizing<Vec<u8>>)> {
        let bytes = Zeroizing::new(random_bytes(SEALING_KEY_LEN)?);
        Self::from_bytes(&bytes).map(|key| (key, bytes))
    }

    /// The key of `bytes`, [`SEALING_KEY_LEN`] of them.
    ///
    /// # Errors
    ///
    /// When `bytes` has another length.
    pub fn from_bytes(bytes: &[u8]) -> CryptoResult<Self> {
        if bytes.len() != SEALING_KEY_LEN {
            return Err(CryptoError::invalid_key(format!(
                "a sealing key has {SEALING_KEY_LEN} bytes, not {}",
                bytes.len()
            )));
        }
        RandomizedNonceKey::new(&AES_256_GCM_SIV, bytes)
            .map(Self)
            .map_err(|_| CryptoError::invalid_key("the sealing key is unusable"))
    }

    /// `plaintext` sealed for `aad`: the nonce, then the ciphertext with its tag.
    ///
    /// # Errors
    ///
    /// When no randomness is available.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> CryptoResult<Vec<u8>> {
        let mut sealed = plaintext.to_vec();
        let nonce = self
            .0
            .seal_in_place_append_tag(Aad::from(aad), &mut sealed)
            .map_err(|_| CryptoError::internal("sealing failed"))?;
        Ok([nonce.as_ref().as_slice(), &sealed].concat())
    }

    /// The plaintext `sealed` holds, when it was sealed with this key for `aad`.
    ///
    /// # Errors
    ///
    /// When `sealed` was sealed with another key or for other data, or was changed since.
    pub fn open(&self, sealed: &[u8], aad: &[u8]) -> CryptoResult<Zeroizing<Vec<u8>>> {
        let unopenable = || CryptoError::malformed("the sealed value does not open with this key");
        if sealed.len() < NONCE_LEN {
            return Err(unopenable());
        }
        let (nonce, ciphertext) = sealed.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| unopenable())?;
        let mut opened = Zeroizing::new(ciphertext.to_vec());
        let plaintext_len = self
            .0
            .open_in_place(nonce, Aad::from(aad), &mut opened)
            .map_err(|_| unopenable())?
            .len();
        opened.truncate(plaintext_len);
        Ok(opened)
    }
}

impl fmt::Debug for SealingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealingKey").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AAD: &[u8] = b"tenant-a";
    const SECRET: &[u8] = b"correct horse battery staple";

    #[test]
    fn sealed_values_open_with_their_key_and_data_only() {
        let (key, bytes) = SealingKey::generate().unwrap();
        let sealed = key.seal(SECRET, AAD).unwrap();
        assert_eq!(key.open(&sealed, AAD).unwrap().as_slice(), SECRET);
        assert_ne!(
            key.seal(SECRET, AAD).unwrap(),
            sealed,
            "every value gets its own nonce"
        );
        assert!(
            !sealed.windows(SECRET.len()).any(|window| window == SECRET),
            "the plaintext does not show"
        );

        assert!(key.open(&sealed, b"tenant-b").is_err(), "other data");
        let (other, _) = SealingKey::generate().unwrap();
        assert!(other.open(&sealed, AAD).is_err(), "another key");
        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(key.open(&tampered, AAD).is_err(), "a changed value");
        assert!(key.open(&sealed[..NONCE_LEN], AAD).is_err(), "a cut value");

        let again = SealingKey::from_bytes(&bytes).unwrap();
        assert_eq!(again.open(&sealed, AAD).unwrap().as_slice(), SECRET);
        assert!(SealingKey::from_bytes(&bytes[1..]).is_err());
    }
}
