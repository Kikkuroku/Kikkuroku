//! XML encryption (XML Encryption Syntax and Processing 1.1) of elements as SAML uses it.

mod algorithm;
mod decrypt;
mod encrypt;

pub use algorithm::DataEncryption;
pub use decrypt::{MAX_ENCRYPTED_KEYS, decrypt_element};
pub use encrypt::encrypt_element;
