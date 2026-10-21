use argon2::{Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version};
use kc_model::SecretHash;

use crate::error::{CryptoError, CryptoResult};
use crate::random::random_bytes;

/// Argon2id parameters. Hashing is deliberately slow: run it on a blocking thread
/// (`tokio::task::spawn_blocking`) in async code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordHashing {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for PasswordHashing {
    fn default() -> Self {
        Self {
            memory_kib: 19_456,
            iterations: 2,
            parallelism: 1,
        }
    }
}

impl PasswordHashing {
    /// Deterministic for a given salt.
    pub fn hash_with_salt(self, password: &str, salt: &[u8]) -> CryptoResult<SecretHash> {
        self.argon2()?
            .hash_password_with_salt(password.as_bytes(), salt)
            .map_err(|e| CryptoError::malformed(format!("cannot hash password: {e}")))
            .and_then(|hash| {
                SecretHash::from_phc(hash.to_string())
                    .map_err(|e| CryptoError::internal(e.to_string()))
            })
    }

    /// Hashes with a fresh random salt.
    pub fn hash(self, password: &str) -> CryptoResult<SecretHash> {
        random_bytes(16).and_then(|salt| self.hash_with_salt(password, &salt))
    }

    /// Whether `hash` was produced with other parameters and should be replaced after the next
    /// successful login.
    pub fn needs_rehash(self, hash: &SecretHash) -> bool {
        !hash.as_phc().starts_with(&self.phc_prefix())
    }

    fn phc_prefix(self) -> String {
        format!(
            "$argon2id$v=19$m={},t={},p={}$",
            self.memory_kib, self.iterations, self.parallelism
        )
    }

    fn argon2(self) -> CryptoResult<Argon2<'static>> {
        Params::new(self.memory_kib, self.iterations, self.parallelism, None)
            .map(|params| Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
            .map_err(|e| CryptoError::malformed(format!("invalid Argon2 parameters: {e}")))
    }
}

/// Verifies against any Argon2 hash, whatever parameters it was created with.
pub fn verify_password(hash: &SecretHash, password: &str) -> bool {
    Argon2::default()
        .verify_password(password.as_bytes(), hash.as_phc())
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHEAP: PasswordHashing = PasswordHashing {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    };

    #[test]
    fn hashes_verify_and_are_salted() {
        let hash = CHEAP.hash("correct horse").unwrap();
        assert!(hash.as_phc().starts_with("$argon2id$v=19$m=64,t=1,p=1$"));
        assert!(verify_password(&hash, "correct horse"));
        assert!(!verify_password(&hash, "wrong horse"));
        assert_ne!(CHEAP.hash("correct horse").unwrap(), hash);
    }

    #[test]
    fn hashing_with_a_salt_is_deterministic() {
        let salt = [7; 16];
        assert_eq!(
            CHEAP.hash_with_salt("pw", &salt),
            CHEAP.hash_with_salt("pw", &salt)
        );
    }

    #[test]
    fn parameter_changes_require_rehash() {
        let hash = CHEAP.hash("pw").unwrap();
        assert!(!CHEAP.needs_rehash(&hash));
        assert!(PasswordHashing::default().needs_rehash(&hash));
    }
}
