use std::num::NonZeroU32;

use chrono::Duration;
use kc_model::{
    ClientInitialAccess, ClientInitialAccessId, Realm, RealmId, RevokedToken, SecretHash,
};

use super::{Fixture, at, parse};
use crate::Store;

fn parse_hash() -> SecretHash {
    SecretHash::from_phc("$sha256$c2VjcmV0").expect("a PHC string")
}

pub async fn client_initial_access(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let accesses = tx.client_initial_access();
    let access = |count: u32, created_at, expires_at| {
        ClientInitialAccess::new(
            ClientInitialAccessId::generate(),
            f.realm,
            parse_hash(),
            NonZeroU32::new(count).unwrap(),
            created_at,
            expires_at,
        )
    };

    let long_lived = accesses.create(access(5, at(), None)).await.unwrap();
    let expiring = accesses
        .create(access(
            5,
            at() - Duration::minutes(1),
            Some(at() + Duration::hours(1)),
        ))
        .await
        .unwrap();
    let single_use = accesses
        .create(access(1, at() + Duration::minutes(1), None))
        .await
        .unwrap();
    let listed: Vec<ClientInitialAccessId> = accesses
        .list(f.realm)
        .await
        .unwrap()
        .into_iter()
        .map(|a| a.id)
        .collect();
    assert_eq!(listed, [expiring.id, long_lived.id, single_use.id]);

    let used = accesses
        .update(single_use.clone().consumed(at()).unwrap())
        .await
        .unwrap();
    assert_eq!(used.remaining, 0);
    assert_eq!(
        accesses.get(f.realm, single_use.id).await.unwrap(),
        Some(used)
    );

    assert_eq!(
        accesses
            .purge(at() + Duration::hours(2), u64::MAX)
            .await
            .unwrap(),
        2
    );
    let remaining: Vec<ClientInitialAccessId> = accesses
        .list(f.realm)
        .await
        .unwrap()
        .into_iter()
        .map(|a| a.id)
        .collect();
    assert_eq!(remaining, [long_lived.id]);
    assert!(accesses.delete(f.realm, long_lived.id).await.unwrap());
    assert!(!accesses.delete(f.realm, long_lived.id).await.unwrap());
}

pub async fn revoked_tokens(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let tokens = tx.revoked_tokens();
    let other = tx
        .realms()
        .create(Realm::new(RealmId::generate(), f.tenant, parse("other")))
        .await
        .unwrap();
    let revoke = |token: &str, minutes: i64| {
        RevokedToken::new(f.realm, token, at() + Duration::minutes(minutes))
    };

    tokens.revoke(revoke("a", 5)).await.unwrap();
    tokens.revoke(revoke("b", 20)).await.unwrap();
    tokens.revoke(revoke("a", 10)).await.unwrap();
    tokens.revoke(revoke("a", 1)).await.unwrap();

    assert!(
        tokens
            .is_revoked(f.realm, "a", at() + Duration::minutes(7))
            .await
            .unwrap()
    );
    assert!(
        !tokens
            .is_revoked(f.realm, "a", at() + Duration::minutes(10))
            .await
            .unwrap()
    );
    assert!(!tokens.is_revoked(f.realm, "unknown", at()).await.unwrap());
    assert!(!tokens.is_revoked(other.context(), "b", at()).await.unwrap());

    assert_eq!(
        tokens
            .purge(at() + Duration::minutes(15), u64::MAX)
            .await
            .unwrap(),
        1
    );
    assert!(
        tokens
            .is_revoked(f.realm, "b", at() + Duration::minutes(15))
            .await
            .unwrap()
    );
}
