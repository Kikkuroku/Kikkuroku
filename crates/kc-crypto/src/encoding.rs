use data_encoding::{BASE32_NOPAD, BASE64URL_NOPAD};

use crate::error::{CryptoError, CryptoResult};

pub fn base64url(bytes: &[u8]) -> String {
    BASE64URL_NOPAD.encode(bytes)
}

pub fn from_base64url(text: &str) -> CryptoResult<Vec<u8>> {
    BASE64URL_NOPAD
        .decode(text.as_bytes())
        .map_err(|e| CryptoError::malformed(format!("invalid base64url: {e}")))
}

pub fn base32(bytes: &[u8]) -> String {
    BASE32_NOPAD.encode(bytes)
}

/// Accepts lower case, spaces and padding as typed by users.
pub fn from_base32(text: &str) -> CryptoResult<Vec<u8>> {
    let normalized: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    BASE32_NOPAD
        .decode(normalized.as_bytes())
        .map_err(|e| CryptoError::malformed(format!("invalid base32: {e}")))
}
