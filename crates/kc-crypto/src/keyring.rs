use kc_model::{KeyAlgorithm, KeyStatus, RealmKey, RealmKeyAlgorithm};

use crate::decryption::DecryptionKey;
use crate::error::CryptoResult;
use crate::jwk::JwkSet;
use crate::key::SigningKey;

/// The loaded keys of one realm, for signing, verification and the JWKS endpoint, and for
/// decrypting what is encrypted for the realm.
#[derive(Debug, Default)]
pub struct KeyRing {
    keys: Vec<SigningKey>,
    decryption: Vec<DecryptionKey>,
}

impl KeyRing {
    /// Expects keys in storage order (priority first); disabled keys are left out.
    pub fn load(keys: &[RealmKey]) -> CryptoResult<Self> {
        let usable = || keys.iter().filter(|key| key.verifies());
        Ok(Self {
            keys: usable()
                .filter(|key| matches!(key.algorithm, RealmKeyAlgorithm::Signing(_)))
                .map(SigningKey::load)
                .collect::<CryptoResult<_>>()?,
            decryption: usable()
                .filter(|key| matches!(key.algorithm, RealmKeyAlgorithm::Encryption(_)))
                .map(DecryptionKey::load)
                .collect::<CryptoResult<_>>()?,
        })
    }

    /// The active and passive encryption keys, which decrypt.
    pub fn decryption(&self) -> &[DecryptionKey] {
        &self.decryption
    }

    /// The preferred active encryption key, which content is to be encrypted for.
    pub fn encrypted_for(&self) -> Option<&DecryptionKey> {
        self.decryption
            .iter()
            .find(|key| key.status() == KeyStatus::Active)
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

    /// Public keys of all active and passive asymmetric keys: the signing keys, then the keys
    /// content is encrypted for (`use: enc`).
    pub fn jwks(&self) -> JwkSet {
        JwkSet {
            keys: self
                .keys
                .iter()
                .filter_map(SigningKey::public_jwk)
                .chain(self.decryption.iter().filter_map(DecryptionKey::public_jwk))
                .collect(),
        }
    }
}
