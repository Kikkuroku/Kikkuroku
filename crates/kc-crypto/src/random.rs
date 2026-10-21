use kc_model::Secret;

use crate::encoding::base64url;
use crate::error::{CryptoError, CryptoResult};

/// `len` bytes from the operating system's CSPRNG.
pub fn random_bytes(len: usize) -> CryptoResult<Vec<u8>> {
    let mut bytes = vec![0; len];
    aws_lc_rs::rand::fill(&mut bytes)
        .map_err(|_| CryptoError::internal("no randomness available"))?;
    Ok(bytes)
}

/// A URL-safe random token with `bytes` bytes of entropy.
pub fn random_token(bytes: usize) -> CryptoResult<Secret> {
    random_bytes(bytes).map(|bytes| Secret::new(base64url(&bytes)))
}
