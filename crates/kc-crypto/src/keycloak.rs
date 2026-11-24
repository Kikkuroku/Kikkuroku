use std::collections::BTreeMap;
use std::fmt;

use data_encoding::BASE64_NOPAD;
use kc_model::{REDACTED, SecretHash};

use crate::encoding::from_base64;
use crate::error::{CryptoError, CryptoResult};
use crate::verifier::{HashVerifiers, Pbkdf2Verifier};
use crate::vocabulary::{keycloak, phc};

const UNSUPPORTED: &str = "not a supported Keycloak password credential";

/// A password credential as Keycloak stores it: the `algorithm`, `hashIterations` and
/// `additionalParameters` of its credential data, and the base64 `salt` and `value` of its
/// secret data. `Debug` redacts the secret data.
#[derive(Clone, PartialEq, Eq)]
pub struct KeycloakPassword {
    pub algorithm: String,
    pub iterations: u32,
    pub parameters: BTreeMap<String, Vec<String>>,
    pub salt: String,
    pub value: String,
}

impl fmt::Debug for KeycloakPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeycloakPassword")
            .field("algorithm", &self.algorithm)
            .field("iterations", &self.iterations)
            .field("parameters", &self.parameters)
            .field("salt", &REDACTED)
            .field("value", &REDACTED)
            .finish()
    }
}

impl KeycloakPassword {
    /// The credential as a PHC hash the built-in verifiers check.
    ///
    /// # Errors
    /// For algorithms other than PBKDF2-SHA-256/512 and Argon2, malformed base64, and
    /// parameters the verifiers do not take.
    pub fn to_phc(&self) -> CryptoResult<SecretHash> {
        let salt = BASE64_NOPAD.encode(&from_base64(&self.salt)?);
        let value = BASE64_NOPAD.encode(&from_base64(&self.value)?);
        let settings = self.settings().ok_or_else(unsupported)?;
        SecretHash::from_phc([settings, salt, value].join(&phc::SEPARATOR.to_string()))
            .ok()
            .filter(|hash| HashVerifiers::built_in().accepts(hash))
            .ok_or_else(unsupported)
    }

    /// The PHC string up to the salt, e.g. `$pbkdf2-sha512$i=27500`.
    fn settings(&self) -> Option<String> {
        match self.algorithm.as_str() {
            keycloak::ARGON2 => self.argon2_settings(),
            algorithm => Pbkdf2Verifier::algorithm(algorithm).map(|_| self.pbkdf2_settings()),
        }
    }

    fn pbkdf2_settings(&self) -> String {
        format!(
            "{sep}{algorithm}{sep}{iterations}",
            sep = phc::SEPARATOR,
            algorithm = self.algorithm,
            iterations = parameter(phc::ITERATIONS, self.iterations),
        )
    }

    fn argon2_settings(&self) -> Option<String> {
        let variant = self
            .parameter(keycloak::TYPE)
            .filter(|variant| keycloak::ARGON2_TYPES.contains(variant))?;
        let version = self.parameter(keycloak::VERSION).and_then(|version| {
            keycloak::ARGON2_VERSIONS
                .iter()
                .find(|(name, _)| *name == version)
                .map(|(_, number)| *number)
        })?;
        let number = |name: &str| self.parameter(name)?.parse::<u32>().ok();
        let costs = [
            parameter(phc::MEMORY, number(keycloak::MEMORY)?),
            parameter(phc::TIME, self.iterations),
            parameter(phc::PARALLELISM, number(keycloak::PARALLELISM)?),
        ]
        .join(&phc::PARAMETER_SEPARATOR.to_string());
        Some(format!(
            "{sep}{argon2}{variant}{sep}{version}{sep}{costs}",
            sep = phc::SEPARATOR,
            argon2 = phc::ARGON2,
            version = parameter(phc::VERSION, version),
        ))
    }

    fn parameter(&self, name: &str) -> Option<&str> {
        self.parameters.get(name)?.first().map(String::as_str)
    }
}

/// A PHC parameter: `name=value`.
fn parameter(name: &str, value: u32) -> String {
    format!("{name}{equals}{value}", equals = phc::PARAMETER_VALUE)
}

fn unsupported() -> CryptoError {
    CryptoError::malformed(UNSUPPORTED)
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use argon2::{Algorithm, Argon2, Params, Version};
    use aws_lc_rs::pbkdf2;
    use data_encoding::BASE64;

    use super::*;
    use crate::password::PasswordHashing;
    use crate::verifier::HashVerifiers;

    const SALT: &[u8] = b"0123456789abcdef";

    fn credential(algorithm: &str, iterations: u32, derived: &[u8]) -> KeycloakPassword {
        KeycloakPassword {
            algorithm: algorithm.to_owned(),
            iterations,
            parameters: BTreeMap::new(),
            salt: BASE64.encode(SALT),
            value: BASE64.encode(derived),
        }
    }

    fn pbkdf2_credential(password: &str) -> KeycloakPassword {
        let mut derived = [0_u8; 64];
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA512,
            NonZeroU32::new(27_500).unwrap(),
            SALT,
            password.as_bytes(),
            &mut derived,
        );
        credential("pbkdf2-sha512", 27_500, &derived)
    }

    /// As Keycloak's Argon2 provider writes it, with cheap costs.
    fn argon2_credential(password: &str) -> KeycloakPassword {
        let mut derived = [0_u8; 32];
        Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(64, 2, 1, Some(32)).unwrap(),
        )
        .hash_password_into(password.as_bytes(), SALT, &mut derived)
        .unwrap();
        let parameters = [
            ("type", "id"),
            ("version", "1.3"),
            ("hashLength", "32"),
            ("memory", "64"),
            ("parallelism", "1"),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_owned(), vec![value.to_owned()]))
        .collect();
        KeycloakPassword {
            parameters,
            ..credential("argon2", 2, &derived)
        }
    }

    #[test]
    fn keycloak_pbkdf2_credentials_verify_and_get_rehashed() {
        let hash = pbkdf2_credential("correct horse").to_phc().unwrap();
        assert!(hash.as_phc().starts_with("$pbkdf2-sha512$i=27500$"));
        assert!(HashVerifiers::built_in().verify(&hash, "correct horse"));
        assert!(!HashVerifiers::built_in().verify(&hash, "wrong horse"));
        assert!(PasswordHashing::default().needs_rehash(&hash));
    }

    #[test]
    fn keycloak_argon2_credentials_verify() {
        let hash = argon2_credential("correct horse").to_phc().unwrap();
        assert!(hash.as_phc().starts_with("$argon2id$v=19$m=64,t=2,p=1$"));
        assert!(HashVerifiers::built_in().verify(&hash, "correct horse"));
        assert!(!HashVerifiers::built_in().verify(&hash, "wrong horse"));
    }

    #[test]
    fn unsupported_credentials_are_refused() {
        let pbkdf2 = pbkdf2_credential("x");
        let argon2 = argon2_credential("x");
        let with = |name: &str, value: &str| KeycloakPassword {
            parameters: argon2
                .parameters
                .clone()
                .into_iter()
                .chain([(name.to_owned(), vec![value.to_owned()])])
                .collect(),
            ..argon2.clone()
        };
        for refused in [
            KeycloakPassword {
                algorithm: "pbkdf2".to_owned(),
                ..pbkdf2.clone()
            },
            KeycloakPassword {
                iterations: u32::MAX,
                ..pbkdf2.clone()
            },
            KeycloakPassword {
                salt: "not base64!".to_owned(),
                ..pbkdf2
            },
            with("type", "x"),
            with("version", "2.0"),
            with("memory", "1"),
            with("memory", "4194304"),
            KeycloakPassword {
                iterations: u32::MAX,
                ..argon2.clone()
            },
            with("parallelism", "1$"),
            KeycloakPassword {
                parameters: BTreeMap::new(),
                ..argon2.clone()
            },
        ] {
            assert!(refused.to_phc().is_err(), "{refused:?}");
        }
    }

    #[test]
    fn debug_redacts_the_secret_data() {
        const SALT: &str = "c2FsdC1vZi10aGUtcGFzc3dvcmQ";
        const HASH: &str = "aGFzaC1vZi10aGUtcGFzc3dvcmQ";
        let password = KeycloakPassword {
            algorithm: phc::PBKDF2_SHA256.to_owned(),
            iterations: 27_500,
            parameters: BTreeMap::new(),
            salt: SALT.to_owned(),
            value: HASH.to_owned(),
        };
        let shown = format!("{password:?}");
        assert!(!shown.contains(SALT) && !shown.contains(HASH), "{shown}");
    }
}
