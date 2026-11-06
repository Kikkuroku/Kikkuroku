use data_encoding::{BASE32_NOPAD, BASE64, BASE64URL_NOPAD, HEXLOWER};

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

/// Lowercase hexadecimal.
pub fn hex(bytes: &[u8]) -> String {
    HEXLOWER.encode(bytes)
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
/// base64 and text around the block ignored.
pub fn pkcs8_from_pem(pem: &str) -> CryptoResult<Vec<u8>> {
    pem_blocks(pem, pem::PRIVATE_KEY).and_then(|blocks| {
        <[Vec<u8>; 1]>::try_from(blocks)
            .map(|[der]| der)
            .map_err(|_| CryptoError::malformed("not a PEM private key"))
    })
}

/// The DER of every `label` block in `text` (RFC 7468), in order. Whitespace in the base64 and
/// text around the blocks is ignored.
pub(crate) fn pem_blocks(text: &str, label: &str) -> CryptoResult<Vec<Vec<u8>>> {
    let end = pem_boundary(pem::END, label);
    text.split(pem_boundary(pem::BEGIN, label).as_str())
        .skip(1)
        .map(|block| {
            block
                .split_once(end.as_str())
                .ok_or_else(|| CryptoError::malformed("a PEM block lacks its end line"))
                .and_then(|(body, _)| from_base64(&body.split_whitespace().collect::<String>()))
        })
        .collect()
}

/// `der` as a PEM block labelled `label` (RFC 7468), ending with a line break.
pub(crate) fn to_pem(label: &str, der: &[u8]) -> String {
    let encoded: Vec<char> = base64(der).chars().collect();
    let lines = encoded
        .chunks(pem::LINE_LEN)
        .map(|line| line.iter().collect::<String>());
    [pem_boundary(pem::BEGIN, label)]
        .into_iter()
        .chain(lines)
        .chain([pem_boundary(pem::END, label)])
        .map(|line| line + pem::LINE_BREAK)
        .collect()
}

fn pem_boundary(kind: &str, label: &str) -> String {
    [pem::BOUNDARY, kind, label, pem::BOUNDARY].concat()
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
