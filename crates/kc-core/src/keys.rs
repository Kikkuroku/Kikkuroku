use std::collections::BTreeSet;

use kc_crypto::{CryptoError, CryptoResult, ImportedMaterial, generate_key, import_key};
use kc_model::{KeyStatus, RealmContext, RealmKey, RealmKeyAlgorithm, RealmKeyId, Timestamp};

/// The priority of the first key of an algorithm.
pub(crate) const DEFAULT_KEY_PRIORITY: i32 = 100;

/// A fresh key of `algorithm`. Key generation is CPU-bound and runs on the blocking thread pool.
pub async fn new_key(
    realm: RealmContext,
    algorithm: RealmKeyAlgorithm,
    created_at: Timestamp,
) -> CryptoResult<RealmKey> {
    tokio::task::spawn_blocking(move || {
        generate_key(RealmKeyId::generate(), realm, algorithm, created_at)
    })
    .await
    .map_err(|stopped| CryptoError::internal(stopped.to_string()))?
}

/// `material`, made elsewhere, as a key of `algorithm`. Parsing it is CPU-bound and runs on the
/// blocking thread pool.
pub async fn imported_key(
    realm: RealmContext,
    algorithm: RealmKeyAlgorithm,
    material: ImportedMaterial,
    created_at: Timestamp,
) -> CryptoResult<RealmKey> {
    tokio::task::spawn_blocking(move || {
        import_key(
            RealmKeyId::generate(),
            realm,
            algorithm,
            material,
            created_at,
        )
    })
    .await
    .map_err(|stopped| CryptoError::internal(stopped.to_string()))?
}

/// The priority above every key of `algorithm` in `keys`.
pub fn priority_above(keys: &[RealmKey], algorithm: RealmKeyAlgorithm) -> i32 {
    keys.iter()
        .filter(|key| key.algorithm == algorithm)
        .map(|key| key.priority)
        .max()
        .map_or(DEFAULT_KEY_PRIORITY, |highest| highest.saturating_add(1))
}

/// A new key and the keys it retires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rotation {
    /// Active, above every key of its algorithm.
    pub created: RealmKey,
    /// The algorithm's other active keys, now passive: they still verify what they signed, or
    /// decrypt what was encrypted for them.
    pub retired: Vec<RealmKey>,
}

/// Rotates the keys of `key`'s algorithm among `keys` to `key`.
pub fn rotation(keys: &[RealmKey], key: RealmKey) -> Rotation {
    let priority = priority_above(keys, key.algorithm);
    let created = key.with_status(KeyStatus::Active).with_priority(priority);
    let retired = keys
        .iter()
        .filter(|existing| existing.algorithm == created.algorithm && existing.signs())
        .map(|existing| existing.clone().with_status(KeyStatus::Passive))
        .collect();
    Rotation { created, retired }
}

/// The algorithms with an active key in `before` and none in `after`; the realm could no
/// longer sign with them, or be encrypted for.
pub fn active_keys_lost(before: &[RealmKey], after: &[RealmKey]) -> BTreeSet<RealmKeyAlgorithm> {
    let active = |keys: &[RealmKey]| -> BTreeSet<RealmKeyAlgorithm> {
        keys.iter()
            .filter(|key| key.signs())
            .map(|key| key.algorithm)
            .collect()
    };
    active(before).difference(&active(after)).copied().collect()
}

#[cfg(test)]
mod tests {
    use kc_model::{
        EncryptionAlgorithm, KeyAlgorithm, KeyMaterial, RealmId, Secret, TenantContext, TenantId,
        Timestamp,
    };

    use super::*;

    fn key(algorithm: impl Into<RealmKeyAlgorithm>, status: KeyStatus, priority: i32) -> RealmKey {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        RealmKey::new(
            RealmKeyId::generate(),
            realm,
            RealmKeyId::generate().to_string(),
            algorithm,
            KeyMaterial::Symmetric(Secret::new("material")),
            Timestamp::now(),
        )
        .with_status(status)
        .with_priority(priority)
    }

    #[test]
    fn new_keys_go_above_every_key_of_their_algorithm() {
        let keys = [
            key(KeyAlgorithm::Rs256, KeyStatus::Active, 100),
            key(KeyAlgorithm::Rs256, KeyStatus::Disabled, 140),
            key(KeyAlgorithm::Hs512, KeyStatus::Active, 500),
        ];
        assert_eq!(priority_above(&keys, KeyAlgorithm::Rs256.into()), 141);
        assert_eq!(
            priority_above(&keys, KeyAlgorithm::Es256.into()),
            DEFAULT_KEY_PRIORITY
        );
    }

    #[test]
    fn rotations_retire_the_active_keys_of_the_algorithm_only() {
        let current = key(KeyAlgorithm::Rs256, KeyStatus::Active, 100);
        let passive = key(KeyAlgorithm::Rs256, KeyStatus::Passive, 90);
        let other = key(KeyAlgorithm::Hs512, KeyStatus::Active, 100);
        let keys = [current.clone(), passive, other];
        let fresh = key(KeyAlgorithm::Rs256, KeyStatus::Disabled, 0);
        let Rotation { created, retired } = rotation(&keys, fresh.clone());
        assert_eq!(
            (created.id, created.status, created.priority),
            (fresh.id, KeyStatus::Active, 101)
        );
        assert_eq!(retired, [current.with_status(KeyStatus::Passive)]);
    }

    #[test]
    fn losing_the_last_active_key_of_an_algorithm_is_detected() {
        let signer = key(KeyAlgorithm::Rs256, KeyStatus::Active, 100);
        let hmac = key(KeyAlgorithm::Hs512, KeyStatus::Active, 100);
        let encryption = key(EncryptionAlgorithm::RsaOaep, KeyStatus::Active, 100);
        let before = [signer.clone(), hmac.clone(), encryption.clone()];
        let passive = [
            signer.clone().with_status(KeyStatus::Passive),
            hmac.clone(),
            encryption.clone().with_status(KeyStatus::Disabled),
        ];
        assert_eq!(
            active_keys_lost(&before, &passive),
            BTreeSet::from([
                KeyAlgorithm::Rs256.into(),
                EncryptionAlgorithm::RsaOaep.into()
            ])
        );
        let rotated = [
            signer.with_status(KeyStatus::Passive),
            key(KeyAlgorithm::Rs256, KeyStatus::Active, 101),
            hmac,
            encryption,
        ];
        assert!(active_keys_lost(&before, &rotated).is_empty());
    }
}
