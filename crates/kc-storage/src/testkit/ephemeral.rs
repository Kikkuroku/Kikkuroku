use std::net::{IpAddr, Ipv4Addr};

use chrono::Duration;
use kc_model::{LoginFailures, Realm, RealmId, SingleUseEntry, User, UserId};

use super::{Fixture, assert_kind, at, parse};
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
    assert_eq!(entries.purge(later, u64::MAX).await.unwrap(), 1);
    assert!(
        entries
            .get(f.realm, "code-1", later)
            .await
            .unwrap()
            .is_some()
    );
    for n in 0..5 {
        let short = SingleUseEntry::new(f.realm, format!("batch-{n}"), later);
        assert!(entries.put_if_absent(short, at()).await.unwrap());
    }
    let in_batches = [
        entries.purge(later, 2).await.unwrap(),
        entries.purge(later, 2).await.unwrap(),
        entries.purge(later, 2).await.unwrap(),
        entries.purge(later, 2).await.unwrap(),
    ];
    assert_eq!(in_batches, [2, 2, 1, 0], "at most the limit at a time");
    assert!(
        entries
            .get(f.realm, "code-1", later)
            .await
            .unwrap()
            .is_some(),
        "unexpired entries stay"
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

    let other = tx
        .realms()
        .create(Realm::new(RealmId::generate(), f.tenant, parse("other")))
        .await
        .unwrap()
        .context();
    let bob = tx.users().create(f.user("bob")).await.unwrap();
    let carol = tx.users().create(f.user("carol")).await.unwrap();
    let dave = tx
        .users()
        .create(User::new(UserId::generate(), other, parse("dave"), at()))
        .await
        .unwrap();
    for failed in [
        LoginFailures::none(f.realm, bob.id),
        LoginFailures::none(f.realm, carol.id),
        LoginFailures::none(other, dave.id),
    ] {
        failures.put(failed).await.unwrap();
    }
    assert_eq!(failures.delete_all(f.realm).await.unwrap(), 2);
    assert_eq!(failures.delete_all(f.realm).await.unwrap(), 0);
    assert!(failures.get(f.realm, bob.id).await.unwrap().is_none());
    assert!(failures.get(other, dave.id).await.unwrap().is_some());

    let now = at() + Duration::hours(1);
    let failed = |realm, user: &User, last_failure, locked_until| LoginFailures {
        failures: 1,
        last_failure,
        last_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        locked_until,
        ..LoginFailures::none(realm, user.id)
    };
    let user = |name| tx.users().create(f.user(name));
    let (erin, frank, grace, heidi, ivan) = (
        user("erin").await.unwrap(),
        user("frank").await.unwrap(),
        user("grace").await.unwrap(),
        user("heidi").await.unwrap(),
        user("ivan").await.unwrap(),
    );
    for record in [
        failed(f.realm, &erin, Some(at()), None),
        failed(f.realm, &frank, Some(at()), Some(now + Duration::hours(1))),
        failed(f.realm, &grace, Some(at() + Duration::minutes(30)), None),
        failed(f.realm, &heidi, None, None),
        failed(f.realm, &ivan, Some(at()), Some(now)),
        failed(other, &dave, Some(at()), None),
    ] {
        failures.put(record).await.unwrap();
    }
    assert_eq!(
        failures
            .purge(f.realm, at() + Duration::minutes(10), now, u64::MAX)
            .await
            .unwrap(),
        2,
        "the old failures of erin, and of ivan, whose lock ends now"
    );
    for (realm, user, kept) in [
        (f.realm, erin.id, false),
        (f.realm, ivan.id, false),
        (f.realm, frank.id, true),
        (f.realm, grace.id, true),
        (f.realm, heidi.id, true),
        (other, dave.id, true),
    ] {
        assert_eq!(
            failures.get(realm, user).await.unwrap().is_some(),
            kept,
            "{user}"
        );
    }
}
