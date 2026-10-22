use argon2::{ARGON2ID_IDENT, Algorithm, Argon2, Params, PasswordHash, PasswordHasher, Version};
use kc_model::SecretHash;

use crate::error::{CryptoError, CryptoResult};
use crate::random::random_bytes;
use crate::verifier::HashVerifiers;

const VERSION: Version = Version::V0x13;
const DEFAULT_MEMORY_KIB: u32 = 19_456;
const DEFAULT_ITERATIONS: u32 = 2;
const DEFAULT_PARALLELISM: u32 = 1;
const SALT_BYTES: usize = 16;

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
            memory_kib: DEFAULT_MEMORY_KIB,
            iterations: DEFAULT_ITERATIONS,
            parallelism: DEFAULT_PARALLELISM,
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
        random_bytes(SALT_BYTES).and_then(|salt| self.hash_with_salt(password, &salt))
    }

    /// Whether `hash` was produced with other parameters and should be replaced after the next
    /// successful login.
    pub fn needs_rehash(self, hash: &SecretHash) -> bool {
        PasswordHash::new(hash.as_phc())
            .ok()
            .filter(|phc| phc.algorithm == ARGON2ID_IDENT && phc.version == Some(VERSION.into()))
            .and_then(|phc| Params::try_from(&phc).ok())
            .is_none_or(|params| {
                (params.m_cost(), params.t_cost(), params.p_cost())
                    != (self.memory_kib, self.iterations, self.parallelism)
            })
    }

    fn argon2(self) -> CryptoResult<Argon2<'static>> {
        Params::new(self.memory_kib, self.iterations, self.parallelism, None)
            .map(|params| Argon2::new(Algorithm::Argon2id, VERSION, params))
            .map_err(|e| CryptoError::malformed(format!("invalid Argon2 parameters: {e}")))
    }
}

/// Verifies with the built-in verifiers: Argon2 with any parameters, and PBKDF2 hashes imported
/// from Keycloak.
pub fn verify_password(hash: &SecretHash, password: &str) -> bool {
    HashVerifiers::built_in().verify(hash, password)
}

/// Whether [`verify_password`] can check passwords against `hash`, e.g. one imported from
/// another system.
pub fn verifiable_password_hash(hash: &SecretHash) -> bool {
    HashVerifiers::built_in().accepts(hash)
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
