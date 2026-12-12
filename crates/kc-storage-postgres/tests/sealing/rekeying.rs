//! Rekeying: secrets stored in the open or sealed with an older data key are sealed with the
//! newest one, and data keys move onto the current key encryption key.

use std::sync::Arc;

use kc_model::TenantId;
use kc_storage::{DataKeyRotation, ErrorKind, KeyEncryptionKey, Rekeyed, Rekeying};
use kc_storage_postgres::{PgStore, UnsealedSecrets};

use super::read_back::read_back;
use super::rows::{rows_of, sealed_values};
use super::secrets::SECRETS;
use super::seed::seed;
use super::{keys, kind, sealed_store};
use crate::support::{TestKey, TestStore, fresh_store};

/// Values holding secrets in a seeded tenant: one per column and row, the realm's two secrets
/// in its settings.
const SEALED_VALUES: u64 = 10;
const FIRST_SEALED: &str = "$kc-sealed$v2$1$";
const SECOND_SEALED: &str = "$kc-sealed$v2$2$";

/// The sealed values of `tenant`'s rows, and whether any row shows one of the secrets.
async fn stored(base: &TestStore, tenant: TenantId) -> (Vec<String>, bool) {
    let mut conn = base.pool().begin().await.unwrap();
    let rows = rows_of(&mut conn, tenant).await;
    let open = SECRETS
        .iter()
        .any(|secret| rows.iter().any(|row| row.contains(secret)));
    (sealed_values(&rows), open)
}

#[tokio::test]
async fn rekeying_seals_secrets_stored_in_the_open() {
    let base = fresh_store().await;
    let seeded = seed(&PgStore::new(base.pool().clone()), "acme").await;
    let key = TestKey::generate("current");
    assert_eq!(
        kind(
            sealed_store(&base, &key)
                .rekey(seeded.tenant, DataKeyRotation::Keep)
                .await
        ),
        Some(ErrorKind::Encryption),
        "rekeying seals no value it would not read"
    );
    let store =
        PgStore::new(base.pool().clone()).with_encryption(keys(&key), UnsealedSecrets::Accepted);

    let rekeyed = store
        .rekey(seeded.tenant, DataKeyRotation::Keep)
        .await
        .unwrap();
    assert_eq!(
        rekeyed,
        Rekeyed {
            resealed: SEALED_VALUES,
            ..Rekeyed::default()
        }
    );
    let (sealed, open) = stored(&base, seeded.tenant).await;
    assert_eq!(sealed.len(), SECRETS.len());
    assert!(!open, "no secret is left in the open");
    assert_eq!(read_back(&store, &seeded).await.unwrap(), SECRETS);
    assert_eq!(
        store
            .rekey(seeded.tenant, DataKeyRotation::Keep)
            .await
            .unwrap(),
        Rekeyed::default(),
        "nothing is left to do"
    );
}

#[tokio::test]
async fn rekeying_wraps_data_keys_with_the_current_key_encryption_key() {
    let base = fresh_store().await;
    let old = TestKey::generate("old");
    let seeded = seed(&sealed_store(&base, &old), "acme").await;
    let new = TestKey::generate("new");
    let rotated = PgStore::new(base.pool().clone()).with_encryption(
        keys(&new).with_previous(Arc::clone(&old) as Arc<dyn KeyEncryptionKey>),
        UnsealedSecrets::Refused,
    );

    let rekeyed = rotated
        .rekey(seeded.tenant, DataKeyRotation::Keep)
        .await
        .unwrap();
    assert_eq!(
        rekeyed,
        Rekeyed {
            rewrapped: 1,
            ..Rekeyed::default()
        }
    );
    let retired = sealed_store(&base, &new);
    assert_eq!(
        read_back(&retired, &seeded).await.unwrap(),
        SECRETS,
        "the old key encryption key is no longer needed"
    );
    assert_eq!(
        kind(read_back(&sealed_store(&base, &old), &seeded).await),
        Some(ErrorKind::Encryption)
    );
}

#[tokio::test]
async fn rotating_data_keys_seals_with_the_newest() {
    let base = fresh_store().await;
    let key = TestKey::generate("current");
    let store = sealed_store(&base, &key);
    let seeded = seed(&store, "acme").await;
    let elsewhere = sealed_store(&base, &key);
    assert_eq!(read_back(&elsewhere, &seeded).await.unwrap(), SECRETS);

    let rekeyed = store
        .rekey(seeded.tenant, DataKeyRotation::Rotate)
        .await
        .unwrap();
    assert_eq!(
        rekeyed,
        Rekeyed {
            added: Some(2),
            resealed: SEALED_VALUES,
            ..Rekeyed::default()
        }
    );
    let (sealed, open) = stored(&base, seeded.tenant).await;
    assert!(!open);
    assert_eq!(sealed.len(), SECRETS.len());
    assert!(
        sealed.iter().all(|value| value.starts_with(SECOND_SEALED)),
        "{sealed:#?}"
    );
    assert!(sealed.iter().all(|value| !value.starts_with(FIRST_SEALED)));
    assert_eq!(
        read_back(&elsewhere, &seeded).await.unwrap(),
        SECRETS,
        "an instance that kept the older data key unwrapped reads the newer one"
    );
}

#[tokio::test]
async fn stores_without_key_encryption_keys_do_not_rekey() {
    let base = fresh_store().await;
    let store = PgStore::new(base.pool().clone());
    let seeded = seed(&store, "acme").await;
    assert_eq!(
        kind(store.rekey(seeded.tenant, DataKeyRotation::Keep).await),
        Some(ErrorKind::Encryption)
    );
}
