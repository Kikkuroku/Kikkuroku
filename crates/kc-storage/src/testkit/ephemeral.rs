use std::net::{IpAddr, Ipv4Addr};

use chrono::Duration;
use kc_model::{LoginFailures, SingleUseEntry, UserId};

use super::{Fixture, assert_kind, at};
use crate::{ErrorKind, Store};

pub async fn single_use_entries(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let entries = tx.single_use();
    let code = |minutes| {
        SingleUseEntry::new(f.realm, "code-1", at() + Duration::minutes(minutes))
            .with("client", "web")
    };

    assert!(entries.put_if_absent(code(1), at()).await.unwrap());
    assert!(!entries.put_if_absent(code(5), at()).await.unwrap());
    assert_eq!(
        entries
            .get(f.realm, "code-1", at())
            .await
            .unwrap()
            .map(|e| e.value),
        Some(code(1).value)
    );

    let taken = entries.take(f.realm, "code-1", at()).await.unwrap();
    assert_eq!(taken.map(|e| e.expires_at), Some(code(1).expires_at));
    assert!(
        entries
            .take(f.realm, "code-1", at())
            .await
            .unwrap()
            .is_none()
    );

    assert!(entries.put_if_absent(code(1), at()).await.unwrap());
    let later = at() + Duration::minutes(2);
    assert!(
        entries
            .get(f.realm, "code-1", later)
            .await
            .unwrap()
            .is_none()
    );
    assert!(entries.put_if_absent(code(10), later).await.unwrap());
    assert!(
        entries
            .put_if_absent(SingleUseEntry::new(f.realm, "par-1", at()), at())
            .await
            .unwrap()
    );
    assert_eq!(entries.purge(later).await.unwrap(), 1);
    assert!(
        entries
            .get(f.realm, "code-1", later)
            .await
            .unwrap()
            .is_some()
    );
    tx.commit().await.unwrap();

    let first = f.tx(store).await;
    let second = f.tx(store).await;
    let taken_first = first
        .single_use()
        .take(f.realm, "code-1", later)
        .await
        .unwrap();
    let taken_second = second.single_use().take(f.realm, "code-1", later).await;
    assert!(taken_first.is_some());
    first.commit().await.unwrap();
    let second_won = match taken_second {
        Ok(Some(_)) => second.commit().await.is_ok(),
        Ok(None) | Err(_) => false,
    };
    assert!(!second_won, "an entry was consumed twice");
}

pub async fn login_failures(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let failures = tx.login_failures();
    let alice = tx.users().create(f.user("alice")).await.unwrap();
    let recorded = LoginFailures {
        failures: 3,
        last_failure: Some(at()),
        last_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        locked_until: Some(at() + Duration::minutes(1)),
        ..LoginFailures::none(f.realm, alice.id)
    };

    assert!(failures.get(f.realm, alice.id).await.unwrap().is_none());
    failures.put(recorded.clone()).await.unwrap();
    assert_eq!(
        failures.get(f.realm, alice.id).await.unwrap(),
        Some(recorded.clone())
    );
    failures
        .put(LoginFailures {
            failures: 4,
            ..recorded
        })
        .await
        .unwrap();
    assert_eq!(
        failures
            .get(f.realm, alice.id)
            .await
            .unwrap()
            .map(|f| f.failures),
        Some(4)
    );
    assert_kind(
        failures
            .put(LoginFailures::none(f.realm, UserId::generate()))
            .await,
        ErrorKind::InvalidReference,
    );

    assert!(failures.delete(f.realm, alice.id).await.unwrap());
    assert!(!failures.delete(f.realm, alice.id).await.unwrap());
    failures
        .put(LoginFailures::none(f.realm, alice.id))
        .await
        .unwrap();
    assert!(tx.users().delete(f.realm, alice.id).await.unwrap());
    assert!(failures.get(f.realm, alice.id).await.unwrap().is_none());
}
