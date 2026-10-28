use kc_model::{KeyAlgorithm, KeyStatus, RealmKey};

use crate::error::CryptoResult;
use crate::jwk::JwkSet;
use crate::key::SigningKey;

/// The loaded keys of one realm, for signing, verification and the JWKS endpoint.
#[derive(Debug, Default)]
pub struct KeyRing {
    keys: Vec<SigningKey>,
}

impl KeyRing {
    /// Expects keys in storage order (priority first); disabled keys are left out.
    pub fn load(keys: &[RealmKey]) -> CryptoResult<Self> {
        keys.iter()
            .filter(|key| key.verifies())
            .map(SigningKey::load)
            .collect::<CryptoResult<Vec<_>>>()
            .map(|keys| Self { keys })
    }

    /// The preferred active key for `algorithm`.
    pub fn signer(&self, algorithm: KeyAlgorithm) -> Option<&SigningKey> {
        self.keys
            .iter()
            .find(|key| key.algorithm() == algorithm && key.status() == KeyStatus::Active)
    }

    /// An active or passive key with `kid`.
    pub fn verifier(&self, kid: &str) -> Option<&SigningKey> {
        self.keys.iter().find(|key| key.kid() == kid)
    }

    /// The keys with a certificate: the active ones, then the passive ones, each in priority
    /// order.
    pub fn certified(&self) -> impl Iterator<Item = &SigningKey> {
        let with = |status| {
            self.keys
                .iter()
                .filter(move |key| key.status() == status && key.certificate().is_some())
        };
        with(KeyStatus::Active).chain(with(KeyStatus::Passive))
    }

    /// Public keys of all active and passive asymmetric keys.
    pub fn jwks(&self) -> JwkSet {
        JwkSet {
            keys: self
                .keys
                .iter()
                .filter_map(SigningKey::public_jwk)
                .collect(),
        }
    }
}
