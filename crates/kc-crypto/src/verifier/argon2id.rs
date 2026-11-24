use argon2::{Argon2, Params, PasswordHash, PasswordVerifier};

use super::HashVerifier;
use crate::vocabulary::phc;

/// More memory would let a stored hash exhaust the server at every login of its user.
const MAX_MEMORY_KIB: u32 = 65_536;
/// More passes or lanes would let a stored hash stall every login of its user.
const MAX_ITERATIONS: u32 = 16;
const MAX_PARALLELISM: u32 = 16;

/// Every Argon2 variant and version whose costs are within what one login may spend.
#[derive(Debug, Clone, Copy, Default)]
pub struct Argon2Verifier;

impl Argon2Verifier {
    fn params(hash: &PasswordHash) -> Option<Params> {
        Params::try_from(hash).ok().filter(|params| {
            params.m_cost() <= MAX_MEMORY_KIB
                && params.t_cost() <= MAX_ITERATIONS
                && params.p_cost() <= MAX_PARALLELISM
        })
    }
}

impl HashVerifier for Argon2Verifier {
    fn handles(&self, algorithm: &str) -> bool {
        algorithm.starts_with(phc::ARGON2)
    }

    fn accepts(&self, hash: &PasswordHash) -> bool {
        hash.salt.is_some() && hash.hash.is_some() && Self::params(hash).is_some()
    }

    fn verify(&self, hash: &PasswordHash, password: &str) -> bool {
        Self::params(hash).is_some()
            && Argon2::default()
                .verify_password(password.as_bytes(), hash)
                .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use kc_model::SecretHash;

    use super::*;
    use crate::password::PasswordHashing;
    use crate::verifier::HashVerifiers;

    const SALT_AND_OUTPUT: &str = "c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA";

    fn hash(memory_kib: u64, iterations: u64, parallelism: u64) -> SecretHash {
        SecretHash::from_phc(format!(
            "$argon2id$v=19$m={memory_kib},t={iterations},p={parallelism}${SALT_AND_OUTPUT}"
        ))
        .unwrap()
    }

    #[test]
    fn costs_up_to_the_bounds_are_accepted() {
        let verifiers = HashVerifiers::built_in();
        assert!(verifiers.accepts(&hash(
            MAX_MEMORY_KIB.into(),
            MAX_ITERATIONS.into(),
            MAX_PARALLELISM.into()
        )));
        assert!(verifiers.accepts(&PasswordHashing::default().hash("x").unwrap()));
    }

    #[test]
    fn costs_beyond_a_bound_are_neither_accepted_nor_computed() {
        let verifiers = HashVerifiers::built_in();
        for beyond in [
            hash(u64::from(MAX_MEMORY_KIB) + 1, 1, 1),
            hash(u64::from(u32::MAX), 1, 1),
            hash(64, u64::from(MAX_ITERATIONS) + 1, 1),
            hash(64, u64::from(u32::MAX), 1),
            hash(1_024, 1, u64::from(MAX_PARALLELISM) + 1),
        ] {
            assert!(!verifiers.accepts(&beyond), "{}", beyond.as_phc());
            assert!(!verifiers.verify(&beyond, "x"), "{}", beyond.as_phc());
        }
    }
}
