use std::num::NonZeroU32;

use argon2::{Argon2, PasswordHash, PasswordVerifier};
use aws_lc_rs::pbkdf2;
use data_encoding::BASE64_NOPAD;
use kc_model::SecretHash;

use crate::encoding::from_base64;
use crate::error::{CryptoError, CryptoResult};
use crate::vocabulary::phc;

/// Checks passwords against the hashes of one algorithm family; only Argon2id is ever used to
/// hash new passwords.
pub trait HashVerifier: Send + Sync {
    /// Whether this verifier checks hashes with the PHC algorithm id `algorithm`.
    fn handles(&self, algorithm: &str) -> bool;

    /// Whether `hash`, of an algorithm this verifier handles, has everything needed to check
    /// passwords against it.
    fn accepts(&self, hash: &PasswordHash) -> bool;

    /// Whether `password` matches `hash`. Runs in constant time with respect to the hash.
    fn verify(&self, hash: &PasswordHash, password: &str) -> bool;
}

/// Every Argon2 variant and version, whatever its parameters.
#[derive(Debug, Clone, Copy, Default)]
pub struct Argon2Verifier;

impl HashVerifier for Argon2Verifier {
    fn handles(&self, algorithm: &str) -> bool {
        algorithm.starts_with(phc::ARGON2)
    }

    fn accepts(&self, hash: &PasswordHash) -> bool {
        hash.salt.is_some() && hash.hash.is_some() && argon2::Params::try_from(hash).is_ok()
    }

    fn verify(&self, hash: &PasswordHash, password: &str) -> bool {
        Argon2::default()
            .verify_password(password.as_bytes(), hash)
            .is_ok()
    }
}

/// PBKDF2 with HMAC-SHA-256 or HMAC-SHA-512 (`$pbkdf2-sha512$i=…$salt$hash`), the hashes
/// Keycloak stores.
#[derive(Debug, Clone, Copy, Default)]
pub struct Pbkdf2Verifier;

impl Pbkdf2Verifier {
    fn algorithm(algorithm: &str) -> Option<pbkdf2::Algorithm> {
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

/// The verifiers passwords are checked with, by the algorithm of the stored hash.
pub struct HashVerifiers(Vec<Box<dyn HashVerifier>>);

impl std::fmt::Debug for HashVerifiers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("HashVerifiers").field(&self.0.len()).finish()
    }
}

impl HashVerifiers {
    /// Argon2 and PBKDF2.
    #[must_use]
    pub fn built_in() -> Self {
        Self(vec![Box::new(Argon2Verifier), Box::new(Pbkdf2Verifier)])
    }

    /// Also `verifier`, e.g. for hashes imported from another system.
    #[must_use]
    pub fn with(self, verifier: impl HashVerifier + 'static) -> Self {
        Self(
            self.0
                .into_iter()
                .chain([Box::new(verifier) as Box<dyn HashVerifier>])
                .collect(),
        )
    }

    /// Whether some verifier can check passwords against `hash`.
    pub fn accepts(&self, hash: &SecretHash) -> bool {
        self.checking(hash, |verifier, phc| verifier.accepts(phc))
    }

    /// Whether `password` matches `hash`; `false` for hashes no verifier handles.
    pub fn verify(&self, hash: &SecretHash, password: &str) -> bool {
        self.checking(hash, |verifier, phc| verifier.verify(phc, password))
    }

    /// `check` with the verifier for the algorithm of `hash`; `false` when none handles it.
    fn checking(
        &self,
        hash: &SecretHash,
        check: impl Fn(&dyn HashVerifier, &PasswordHash) -> bool,
    ) -> bool {
        PasswordHash::new(hash.as_phc()).is_ok_and(|phc| {
            self.0
                .iter()
                .find(|verifier| verifier.handles(phc.algorithm.as_str()))
                .is_some_and(|verifier| check(verifier.as_ref(), &phc))
        })
    }
}

/// A PHC hash from Keycloak's PBKDF2 credential: its `algorithm` (`pbkdf2-sha256` or
/// `pbkdf2-sha512`), `hashIterations`, and the base64 `salt` and `value`.
///
/// # Errors
/// For other algorithms, zero iterations or malformed base64.
pub fn keycloak_pbkdf2_hash(
    algorithm: &str,
    iterations: u32,
    salt: &str,
    value: &str,
) -> CryptoResult<SecretHash> {
    let invalid = || CryptoError::malformed(UNSUPPORTED_KEYCLOAK_HASH);
    if Pbkdf2Verifier::algorithm(algorithm).is_none()
        || iterations == 0
        || iterations > MAX_PBKDF2_ITERATIONS
    {
        return Err(invalid());
    }
    let salt = BASE64_NOPAD.encode(&from_base64(salt)?);
    let value = BASE64_NOPAD.encode(&from_base64(value)?);
    SecretHash::from_phc(format!(
        "{sep}{algorithm}{sep}{param}={iterations}{sep}{salt}{sep}{value}",
        sep = phc::SEPARATOR,
        param = phc::ITERATIONS,
    ))
    .map_err(|_| invalid())
}

/// More iterations would let a stored hash stall every login of its user.
const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;

const UNSUPPORTED_KEYCLOAK_HASH: &str = "not a supported Keycloak PBKDF2 credential";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::base64url;
    use crate::password::PasswordHashing;

    /// A Keycloak `pbkdf2-sha512` credential of the password `password`, 27500 iterations.
    fn keycloak_credential(password: &str) -> (String, String) {
        let salt = b"0123456789abcdef";
        let derived = {
            let mut out = [0_u8; 64];
            pbkdf2::derive(
                pbkdf2::PBKDF2_HMAC_SHA512,
                NonZeroU32::new(27_500).unwrap(),
                salt,
                password.as_bytes(),
                &mut out,
            );
            out
        };
        let standard = |bytes: &[u8]| data_encoding::BASE64.encode(bytes);
        (standard(salt), standard(&derived))
    }

    #[test]
    fn keycloak_pbkdf2_hashes_verify_and_reject_wrong_passwords() {
        let (salt, value) = keycloak_credential("correct horse");
        let hash = keycloak_pbkdf2_hash(phc::PBKDF2_SHA512, 27_500, &salt, &value).unwrap();
        assert!(hash.as_phc().starts_with("$pbkdf2-sha512$i=27500$"));
        let verifiers = HashVerifiers::built_in();
        assert!(verifiers.verify(&hash, "correct horse"));
        assert!(!verifiers.verify(&hash, "wrong horse"));
        assert!(PasswordHashing::default().needs_rehash(&hash));
    }

    #[test]
    fn argon2_hashes_still_verify_and_unknown_algorithms_never_do() {
        let cheap = PasswordHashing {
            memory_kib: 64,
            iterations: 1,
            parallelism: 1,
        };
        let hash = cheap.hash("secret").unwrap();
        assert!(HashVerifiers::built_in().verify(&hash, "secret"));
        let unknown = SecretHash::from_phc(format!("$md5${}", base64url(b"x"))).unwrap();
        assert!(!HashVerifiers::built_in().verify(&unknown, "x"));
        assert!(keycloak_pbkdf2_hash("pbkdf2", 1, "AA==", "AA==").is_err());
        assert!(keycloak_pbkdf2_hash(phc::PBKDF2_SHA512, u32::MAX, "AA==", "AA==").is_err());
    }

    #[test]
    fn only_complete_hashes_of_handled_algorithms_are_accepted() {
        let verifiers = HashVerifiers::built_in();
        let (salt, value) = keycloak_credential("x");
        let pbkdf2 = keycloak_pbkdf2_hash(phc::PBKDF2_SHA512, 27_500, &salt, &value).unwrap();
        assert!(verifiers.accepts(&pbkdf2));
        assert!(verifiers.accepts(&PasswordHashing::default().hash("x").unwrap()));
        for refused in [
            "$md5$eA",
            "$pbkdf2-sha256$i=0$c2FsdHNhbHQ$aGFzaA",
            "$pbkdf2-sha256$i=1000",
            "$argon2id$v=19$m=64,t=1,p=1",
            "$argon2id$v=19$m=1,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2g",
        ] {
            assert!(
                !verifiers.accepts(&SecretHash::from_phc(refused).unwrap()),
                "{refused}"
            );
        }
    }
}
