use chrono::Duration;
use kc_model::{Email, OutgoingEmail, OutgoingEmailId, Realm, RealmContext, RealmId, Timestamp};

use super::{Fixture, assert_kind, at, parse};
use crate::{ErrorKind, Store};

const TO: &str = "jane@example.com";
const SUBJECT: &str = "Verify your email";
const TEXT: &str = "Open the link below.";
const HTML: &str = "<p>Open the link below.</p>";
const OTHER_SUBJECT: &str = "Changed";
const ERROR: &str = "connection refused";
const OTHER_REALM: &str = "other";
const ALL: usize = 10;

fn email(realm: RealmContext, created_at: Timestamp) -> OutgoingEmail {
    OutgoingEmail::new(
        OutgoingEmailId::generate(),
        realm,
        Email::parse(TO).unwrap(),
        SUBJECT,
        TEXT,
        HTML,
        created_at,
    )
}

fn ids(emails: &[OutgoingEmail]) -> Vec<OutgoingEmailId> {
    emails.iter().map(|email| email.id).collect()
}

pub async fn outgoing_emails(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let outbox = tx.outgoing_emails();
    let first = outbox.enqueue(email(f.realm, at())).await.unwrap();
    let second = outbox
        .enqueue(email(f.realm, at() + Duration::minutes(1)))
        .await
        .unwrap();
    let later = outbox
        .enqueue(email(f.realm, at() + Duration::minutes(10)))
        .await
        .unwrap();
    assert_kind(
        outbox
            .enqueue(email(f.tenant.realm(RealmId::generate()), at()))
            .await,
        ErrorKind::InvalidReference,
    );
    assert_eq!(
        outbox.get(f.realm, first.id).await.unwrap(),
        Some(first.clone())
    );

    let now = at() + Duration::minutes(5);
    assert_eq!(
        ids(&outbox.due(now, ALL).await.unwrap()),
        [first.id, second.id],
        "due e-mails, waiting longest first"
    );
    assert_eq!(ids(&outbox.due(now, 1).await.unwrap()), [first.id]);

    let claimed = outbox
        .update(OutgoingEmail {
            subject: OTHER_SUBJECT.to_owned(),
            ..first.clone().attempting(at() + Duration::minutes(30))
        })
        .await
        .unwrap();
    assert_eq!(claimed.version, first.version + 1);
    assert_eq!(claimed.attempts, 1);
    assert_eq!(claimed.subject, SUBJECT, "the message stays as enqueued");
    assert_kind(
        outbox.update(first.clone().attempting(now)).await,
        ErrorKind::StaleVersion,
    );
    assert_eq!(
        ids(&outbox.due(now, ALL).await.unwrap()),
        [second.id],
        "a claimed e-mail waits for its next attempt"
    );
    let failed = outbox.update(claimed.failed(ERROR)).await.unwrap();
    assert_eq!(
        outbox.get(f.realm, first.id).await.unwrap(),
        Some(failed.clone())
    );
    assert_eq!(failed.last_error.as_deref(), Some(ERROR));

    assert!(outbox.delete(f.realm, second.id).await.unwrap());
    assert!(!outbox.delete(f.realm, second.id).await.unwrap());
    assert_eq!(
        ids(&outbox.due(at() + Duration::hours(1), ALL).await.unwrap()),
        [later.id, first.id]
    );

    let other = tx
        .realms()
        .create(Realm::new(
            RealmId::generate(),
            f.tenant,
            parse(OTHER_REALM),
        ))
        .await
        .unwrap();
    let foreign = outbox.enqueue(email(other.context(), at())).await.unwrap();
    assert!(tx.realms().delete(other.context()).await.unwrap());
    assert_eq!(outbox.get(other.context(), foreign.id).await.unwrap(), None);
    tx.commit().await.unwrap();
}
