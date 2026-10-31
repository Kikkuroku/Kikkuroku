//! Instances claiming queued e-mails and events at once.

use std::time::Duration;

use chrono::{TimeZone, Utc};
use kc_model::{
    Email, Event, EventId, EventKind, LoginEvent, OutgoingEmail, OutgoingEmailId, OutgoingEvent,
    OutgoingEventId, Realm, RealmContext, RealmId, Tenant, TenantId, Timestamp,
};
use kc_storage::{ErrorKind, Store};

use crate::support::fresh_store;

const QUEUED: usize = 3;
const ALL: usize = 10;
/// Longer than a claim takes; a claim that waits for another transaction runs into it.
const WITHOUT_WAITING: Duration = Duration::from_secs(5);

fn at() -> Timestamp {
    Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0)
        .single()
        .expect("valid timestamp")
}

fn later() -> Timestamp {
    at() + chrono::Duration::hours(1)
}

/// The tenant `acme` with the realm `main`.
async fn realm(store: &dyn Store) -> (Tenant, RealmContext) {
    let sys = store.begin_system().await.unwrap();
    let tenant = sys
        .tenants()
        .create(Tenant::new(
            TenantId::generate(),
            "acme".parse().unwrap(),
            at(),
        ))
        .await
        .unwrap();
    sys.commit().await.unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    let realm = tx
        .realms()
        .create(Realm::new(
            RealmId::generate(),
            tenant.context(),
            "main".parse().unwrap(),
        ))
        .await
        .unwrap()
        .context();
    tx.commit().await.unwrap();
    (tenant, realm)
}

async fn queued_emails(store: &dyn Store, tenant: &Tenant, realm: RealmContext) {
    let tx = store.begin(tenant.context()).await.unwrap();
    for _ in 0..QUEUED {
        tx.outgoing_emails()
            .enqueue(OutgoingEmail::new(
                OutgoingEmailId::generate(),
                realm,
                Email::parse("jane@example.com").unwrap(),
                "Subject",
                "Text",
                "<p>Text</p>",
                at(),
            ))
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn concurrent_senders_claim_different_emails() {
    let store = fresh_store().await;
    let (tenant, realm) = realm(&store).await;
    queued_emails(&store, &tenant, realm).await;

    let first = store.begin(tenant.context()).await.unwrap();
    let second = store.begin(tenant.context()).await.unwrap();
    let mine = first.outgoing_emails().due(at(), 1).await.unwrap();
    let theirs = tokio::time::timeout(WITHOUT_WAITING, second.outgoing_emails().due(at(), ALL))
        .await
        .expect("not waiting for the first sender")
        .unwrap();
    assert_eq!(mine.len(), 1);
    assert_eq!(
        theirs.len(),
        QUEUED - 1,
        "the first sender's e-mail is left out"
    );
    assert!(theirs.iter().all(|email| email.id != mine[0].id));

    for (tx, claimed) in [(&first, mine), (&second, theirs)] {
        for email in claimed {
            tx.outgoing_emails()
                .update(email.attempting(later()))
                .await
                .unwrap();
        }
    }
    first.commit().await.unwrap();
    second.commit().await.unwrap();

    let after = store.begin(tenant.context()).await.unwrap();
    assert_eq!(after.outgoing_emails().due(at(), ALL).await.unwrap(), []);
    let attempts: Vec<u32> = after
        .outgoing_emails()
        .due(later(), ALL)
        .await
        .unwrap()
        .iter()
        .map(|email| email.attempts)
        .collect();
    assert_eq!(attempts, [1; QUEUED], "each claimed once");
}

#[tokio::test]
async fn concurrent_deliverers_claim_different_events() {
    let store = fresh_store().await;
    let (tenant, realm) = realm(&store).await;
    let tx = store.begin(tenant.context()).await.unwrap();
    for _ in 0..QUEUED {
        let event = Event::Login(LoginEvent::new(
            EventId::generate(),
            realm,
            EventKind::Login,
            at(),
        ));
        tx.outgoing_events()
            .enqueue(OutgoingEvent::new(
                OutgoingEventId::generate(),
                "webhook".parse().unwrap(),
                event,
                at(),
            ))
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();

    let first = store.begin(tenant.context()).await.unwrap();
    let second = store.begin(tenant.context()).await.unwrap();
    let mine = first.outgoing_events().due(at(), 2).await.unwrap();
    let theirs = tokio::time::timeout(WITHOUT_WAITING, second.outgoing_events().due(at(), ALL))
        .await
        .expect("not waiting for the first deliverer")
        .unwrap();
    assert_eq!((mine.len(), theirs.len()), (2, QUEUED - 2));
    assert!(
        theirs
            .iter()
            .all(|event| mine.iter().all(|own| own.id != event.id))
    );
}

#[tokio::test]
async fn a_claim_behind_a_committed_one_is_a_retryable_conflict() {
    let store = fresh_store().await;
    let (tenant, realm) = realm(&store).await;
    queued_emails(&store, &tenant, realm).await;

    let late = store.begin(tenant.context()).await.unwrap();
    let snapshot = late.outgoing_emails().due(at(), 0).await.unwrap();
    assert_eq!(snapshot, [], "the late sender's snapshot is taken");

    let early = store.begin(tenant.context()).await.unwrap();
    for email in early.outgoing_emails().due(at(), ALL).await.unwrap() {
        early
            .outgoing_emails()
            .update(email.attempting(later()))
            .await
            .unwrap();
    }
    early.commit().await.unwrap();

    let error = late
        .outgoing_emails()
        .due(at(), ALL)
        .await
        .expect_err("the late sender's snapshot still shows the claimed e-mails as due");
    assert_eq!(error.kind(), ErrorKind::Conflict);
    assert!(error.is_retryable());
}
