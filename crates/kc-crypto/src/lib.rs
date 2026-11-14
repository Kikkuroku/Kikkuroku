#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

mod decryption;
mod encoding;
mod error;
mod import;
mod jwe;
mod jwk;
mod jws;
mod key;
mod keycloak;
mod keyring;
mod mac;
pub mod otp;
mod password;
mod random;
mod recovery;
mod sealing;
mod secret;
mod token_hash;
mod verifier;
mod vocabulary;
pub mod webauthn;
pub mod x509;

/// A stored hash in the PHC string format, as [`HashVerifier`]s receive it.
pub use argon2::PasswordHash;
pub use decryption::{DecryptionKey, OaepHash};
pub use encoding::{
    base32, base64, base64url, from_base32, from_base64, from_base64url, hex, pkcs8_from_pem,
};
pub use error::{CryptoError, CryptoErrorKind, CryptoResult};
pub use import::{ImportedMaterial, import_key};
pub use jwe::{EncryptedJwe, EncryptionKey, JweHeader, encrypt, is_jwe};
pub use jwk::{EcCurve, Jwk, JwkAlgorithm, JwkParams, JwkSet, OkpCurve};
pub use jws::{JwsHeader, UnverifiedJws, VerificationKey, sign};
pub use key::{SigningKey, generate_key};
pub use keycloak::KeycloakPassword;
pub use keyring::KeyRing;
pub use mac::hmac_sha256;
pub use password::PasswordHashing;
pub use random::{random_bytes, random_token};
pub use recovery::{generate_recovery_codes, hash_recovery_code, verify_recovery_code};
pub use sealing::{SEALING_KEY_LEN, SealingKey};
pub use secret::{
    generate_secret, hash_secret, secret_mac, verifiable_secret_hash, verify_secret,
    verify_secret_mac,
};
pub use token_hash::{
    fingerprint, s256_challenge, same_bytes, sha1_hex_upper, sha256, sha256_hex, token_hash,
};
pub use verifier::{Argon2Verifier, HashVerifier, HashVerifiers, Pbkdf2Verifier};
pub use zeroize::Zeroizing;
