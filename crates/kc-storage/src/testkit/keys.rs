use chrono::Duration;
use kc_model::{
    EncryptionAlgorithm, KeyAlgorithm, KeyMaterial, KeyStatus, RealmKey, RealmKeyId, Secret,
    X509Certificate,
};

use super::{Fixture, assert_kind, at};
use crate::{ErrorKind, Store};

pub async fn realm_keys(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let keys = tx.keys();
    let key = |kid: &str, algorithm, minutes: i64| {
        RealmKey::new(
            RealmKeyId::generate(),
            f.realm,
            kid,
            algorithm,
            KeyMaterial::Pkcs8(Secret::new(format!("pkcs8-{kid}"))),
            at() + Duration::minutes(minutes),
        )
    };

    let first = keys
        .create(
            key("rs-1", KeyAlgorithm::Rs256, 0)
                .with_priority(100)
                .with_certificate(X509Certificate::new("certificate-rs-1")),
        )
        .await
        .unwrap();
    let second = keys
        .create(key("rs-2", KeyAlgorithm::Rs256, 5).with_priority(100))
        .await
        .unwrap();
    let hmac = keys
        .create(key("hs-1", KeyAlgorithm::Hs512, 10).with_priority(50))
        .await
        .unwrap();
    assert_kind(
        keys.create(key("rs-1", KeyAlgorithm::Es256, 20)).await,
        ErrorKind::Duplicate,
    );

    let listed: Vec<String> = keys
        .list(f.realm)
        .await
        .unwrap()
        .into_iter()
        .map(|k| k.kid)
        .collect();
    assert_eq!(listed, ["rs-2", "rs-1", "hs-1"]);
    assert_eq!(
        keys.get_by_kid(f.realm, "hs-1")
            .await
            .unwrap()
            .map(|k| k.id),
        Some(hmac.id)
    );

    let passive = keys
        .update(first.clone().with_status(KeyStatus::Passive))
        .await
        .unwrap();
    assert!(passive.verifies() && !passive.signs());
    assert_kind(
        keys.update(RealmKey {
            material: KeyMaterial::Pkcs8(Secret::new("other")),
            ..passive.clone()
        })
        .await,
        ErrorKind::Constraint,
    );
    assert_kind(
        keys.update(
            passive
                .clone()
                .with_certificate(X509Certificate::new("other")),
        )
        .await,
        ErrorKind::Constraint,
    );
    assert_kind(
        keys.update(RealmKey {
            certificate: None,
            ..passive.clone()
        })
        .await,
        ErrorKind::Constraint,
    );
    assert_kind(
        keys.update(RealmKey {
            algorithm: KeyAlgorithm::Rs512.into(),
            ..passive.clone()
        })
        .await,
        ErrorKind::Constraint,
    );
    assert_eq!(keys.get(f.realm, first.id).await.unwrap(), Some(passive));

    assert!(keys.delete(f.realm, second.id).await.unwrap());
    assert!(!keys.delete(f.realm, second.id).await.unwrap());

    let encryption = keys
        .create(
            RealmKey::new(
                RealmKeyId::generate(),
                f.realm,
                "enc-1",
                EncryptionAlgorithm::RsaOaep,
                KeyMaterial::Pkcs8(Secret::new("pkcs8-enc-1")),
                at(),
            )
            .with_certificate(X509Certificate::new("certificate-enc-1")),
        )
        .await
        .unwrap();
    assert_eq!(
        keys.get_by_kid(f.realm, "enc-1").await.unwrap(),
        Some(encryption)
    );
}
