use std::num::NonZeroU32;

use argon2::PasswordHash;
use aws_lc_rs::pbkdf2;

use super::HashVerifier;
use crate::vocabulary::phc;

/// More iterations would let a stored hash stall every login of its user.
const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;

/// PBKDF2 with HMAC-SHA-256 or HMAC-SHA-512 (`$pbkdf2-sha512$i=…$salt$hash`), the hashes
/// Keycloak stores.
#[derive(Debug, Clone, Copy, Default)]
pub struct Pbkdf2Verifier;

impl Pbkdf2Verifier {
    pub(crate) fn algorithm(algorithm: &str) -> Option<pbkdf2::Algorithm> {
        match algorithm {
            phc::PBKDF2_SHA256 => Some(pbkdf2::PBKDF2_HMAC_SHA256),
            phc::PBKDF2_SHA512 => Some(pbkdf2::PBKDF2_HMAC_SHA512),
            _ => None,
        }
    }

    fn parts(hash: &PasswordHash) -> Option<Pbkdf2Parts> {
        let iterations = hash
            .params
            .get_decimal(phc::ITERATIONS)
            .filter(|iterations| *iterations <= MAX_PBKDF2_ITERATIONS)
            .and_then(NonZeroU32::new)?;
        Some(Pbkdf2Parts {
            algorithm: Self::algorithm(hash.algorithm.as_str())?,
            iterations,
            salt: hash.salt.as_ref()?.as_ref().to_vec(),
            derived: hash.hash?.as_bytes().to_vec(),
        })
    }
}

struct Pbkdf2Parts {
    algorithm: pbkdf2::Algorithm,
    iterations: NonZeroU32,
    salt: Vec<u8>,
    derived: Vec<u8>,
}

impl HashVerifier for Pbkdf2Verifier {
    fn handles(&self, algorithm: &str) -> bool {
        Self::algorithm(algorithm).is_some()
    }

    fn accepts(&self, hash: &PasswordHash) -> bool {
        Self::parts(hash).is_some()
    }

    fn verify(&self, hash: &PasswordHash, password: &str) -> bool {
        Self::parts(hash).is_some_and(|parts| {
            pbkdf2::verify(
                parts.algorithm,
                parts.iterations,
                &parts.salt,
                password.as_bytes(),
                &parts.derived,
            )
            .is_ok()
        })
    }
}
