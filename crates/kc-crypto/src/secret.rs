use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hmac;
use kc_model::vocabulary::separator::PHC_FIELD;
use kc_model::{Secret, SecretHash};

use crate::encoding::{base64url, from_base64url};
use crate::error::CryptoResult;
use crate::random::random_token;
use crate::vocabulary::phc;

const SECRET_BYTES: usize = 32;

/// Hash of a high-entropy secret (client secret, recovery code). Unsalted SHA-256 is enough
/// because such secrets cannot be guessed; never use it for passwords.
#[expect(
    clippy::missing_panics_doc,
    reason = "the PHC string is well-formed by construction"
)]
pub fn hash_secret(secret: &str) -> SecretHash {
    let encoded = base64url(digest(&SHA256, secret.as_bytes()).as_ref());
    SecretHash::from_phc([PHC_FIELD, phc::SHA256, PHC_FIELD, &encoded].concat())
        .expect("a $-prefixed digest is a valid PHC string")
}

/// Whether `hash` is a secret hash [`verify_secret`] can check, e.g. one exported elsewhere.
pub fn verifiable_secret_hash(hash: &SecretHash) -> bool {
    let prefix = [PHC_FIELD, phc::SHA256, PHC_FIELD].concat();
    hash.as_phc()
        .strip_prefix(prefix.as_str())
        .and_then(|digest| from_base64url(digest).ok())
        .is_some_and(|digest| digest.len() == SHA256.output_len())
}

/// Constant-time check of `candidate` against `hash`.
pub fn verify_secret(hash: &SecretHash, candidate: &str) -> bool {
    verify_slices_are_equal(
        hash_secret(candidate).as_phc().as_bytes(),
        hash.as_phc().as_bytes(),
    )
    .is_ok()
}

/// The MAC of `message` under the secret `key` (HMAC-SHA256, base64url): only holders of the
/// key can compute it.
pub fn secret_mac(key: &str, message: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes());
    base64url(hmac::sign(&key, message.as_bytes()).as_ref())
}

/// Constant-time check of `mac` as the [`secret_mac`] of `message` under `key`.
pub fn verify_secret_mac(key: &str, message: &str, mac: &str) -> bool {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes());
    from_base64url(mac).is_ok_and(|tag| hmac::verify(&key, message.as_bytes(), &tag).is_ok())
}

/// A new client secret (256 bits) and its hash.
pub fn generate_secret() -> CryptoResult<(Secret, SecretHash)> {
    random_token(SECRET_BYTES).map(|secret| {
        let hash = hash_secret(secret.expose());
        (secret, hash)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "key";
    const OTHER_KEY: &str = "other key";
    const MESSAGE: &str = "message";
    const OTHER_MESSAGE: &str = "other message";

    #[test]
    fn macs_verify_only_under_their_key_and_message() {
        let mac = secret_mac(KEY, MESSAGE);
        assert!(verify_secret_mac(KEY, MESSAGE, &mac));
        assert!(!verify_secret_mac(OTHER_KEY, MESSAGE, &mac));
        assert!(!verify_secret_mac(KEY, OTHER_MESSAGE, &mac));
        assert!(!verify_secret_mac(KEY, MESSAGE, MESSAGE));
    }

    #[test]
    fn generated_secrets_verify_against_their_hash() {
        let (secret, hash) = generate_secret().unwrap();
        assert!(verify_secret(&hash, secret.expose()));
        assert!(!verify_secret(&hash, "guess"));
        assert_eq!(secret.expose().len(), 43);
    }

    #[test]
    fn only_secret_hashes_are_verifiable() {
        assert!(verifiable_secret_hash(&hash_secret("secret")));
        for other in [
            "$sha256$c2hvcnQ",
            "$argon2id$v=19$m=64,t=1,p=1$c2FsdA$aGFzaA",
        ] {
            assert!(
                !verifiable_secret_hash(&SecretHash::from_phc(other).unwrap()),
                "{other}"
            );
        }
    }
}
