use data_encoding::{BASE32_NOPAD, BASE64, BASE64URL_NOPAD};

use crate::error::{CryptoError, CryptoResult};
use crate::vocabulary::encoding::BASE32_PADDING;
use crate::vocabulary::pem;

pub fn base64url(bytes: &[u8]) -> String {
    BASE64URL_NOPAD.encode(bytes)
}

pub fn from_base64url(text: &str) -> CryptoResult<Vec<u8>> {
    BASE64URL_NOPAD
        .decode(text.as_bytes())
        .map_err(|e| CryptoError::malformed(format!("invalid base64url: {e}")))
}

/// Standard base64 with padding.
pub fn base64(bytes: &[u8]) -> String {
    BASE64.encode(bytes)
}

/// Standard base64 with padding, as in HTTP Basic credentials.
pub fn from_base64(text: &str) -> CryptoResult<Vec<u8>> {
    BASE64
        .decode(text.as_bytes())
        .map_err(|e| CryptoError::malformed(format!("invalid base64: {e}")))
}

/// The DER of the PKCS #8 private key `pem` encodes (RFC 7468 section 10), whitespace in its
/// base64 ignored.
pub fn pkcs8_from_pem(pem: &str) -> CryptoResult<Vec<u8>> {
    let begin = [pem::BOUNDARY, pem::BEGIN, pem::PRIVATE_KEY, pem::BOUNDARY].concat();
    let end = [pem::BOUNDARY, pem::END, pem::PRIVATE_KEY, pem::BOUNDARY].concat();
    let body = pem
        .trim()
        .strip_prefix(begin.as_str())
        .and_then(|rest| rest.strip_suffix(end.as_str()))
        .ok_or_else(|| CryptoError::malformed("not a PEM private key"))?;
    from_base64(&body.split_whitespace().collect::<String>())
}

pub fn base32(bytes: &[u8]) -> String {
    BASE32_NOPAD.encode(bytes)
}

/// Accepts lower case, spaces and padding as typed by users.
pub fn from_base32(text: &str) -> CryptoResult<Vec<u8>> {
    let normalized: String = text
        .chars()
        .filter(|&c| !c.is_whitespace() && c != BASE32_PADDING)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    BASE32_NOPAD
        .decode(normalized.as_bytes())
        .map_err(|e| CryptoError::malformed(format!("invalid base32: {e}")))
}
