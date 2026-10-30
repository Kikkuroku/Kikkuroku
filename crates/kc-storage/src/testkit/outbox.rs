use chrono::Duration;
use kc_model::{
    AdminActor, AdminEvent, AdminOperation, AdminResource, Email, Event, EventId, EventKind,
    LoginEvent, OutgoingEmail, OutgoingEmailId, OutgoingEvent, OutgoingEventId, ProviderId, Realm,
    RealmContext, RealmId, Secret, Timestamp,
};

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
const SINK: &str = "webhook";
const OTHER_SINK: &str = "kafka";
const RESOURCE_PATH: &str = "users/1";
const DETAIL: &str = "username";
const DETAIL_VALUE: &str = "jane";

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
            subject: Secret::new(OTHER_SUBJECT),
            ..first.clone().attempting(at() + Duration::minutes(30))
        })
        .await
        .unwrap();
    assert_eq!(claimed.version, first.version + 1);
    assert_eq!(claimed.attempts, 1);
    assert_eq!(
        claimed.subject.expose(),
        SUBJECT,
        "the message stays as enqueued"
    );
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

fn login(realm: RealmContext, time: Timestamp) -> Event {
    Event::Login(
        LoginEvent::new(EventId::generate(), realm, EventKind::Login, time)
            .with_detail(DETAIL, DETAIL_VALUE),
    )
}

fn admin(realm: RealmContext, time: Timestamp) -> Event {
    Event::Admin(AdminEvent {
        id: EventId::generate(),
        tenant_id: realm.tenant_id(),
        realm_id: realm.realm_id(),
        time,
        operation: AdminOperation::Update,
        resource: AdminResource::User,
        resource_path: RESOURCE_PATH.to_owned(),
        representation: None,
        actor: AdminActor {
            realm_id: realm.realm_id(),
            client_id: None,
            user_id: None,
            ip_address: None,
        },
        error: None,
    })
}

fn queued(sink: &str, event: Event) -> OutgoingEvent {
    let time = event.time();
    OutgoingEvent::new(
        OutgoingEventId::generate(),
        parse::<ProviderId>(sink),
        event,
        time,
    )
}

fn event_ids(events: &[OutgoingEvent]) -> Vec<OutgoingEventId> {
    events.iter().map(|event| event.id).collect()
}

pub async fn outgoing_events(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let outbox = tx.outgoing_events();
    assert_eq!(outbox.oldest().await.unwrap(), None);
    let first = outbox
        .enqueue(queued(SINK, login(f.realm, at())))
        .await
        .unwrap();
    let second = outbox
        .enqueue(queued(
            OTHER_SINK,
            admin(f.realm, at() + Duration::minutes(1)),
        ))
        .await
        .unwrap();
    let later = outbox
        .enqueue(queued(SINK, login(f.realm, at() + Duration::minutes(10))))
        .await
        .unwrap();
    assert_kind(
        outbox
            .enqueue(queued(
                SINK,
                login(f.tenant.realm(RealmId::generate()), at()),
            ))
            .await,
        ErrorKind::InvalidReference,
    );
    assert_eq!(
        outbox.get(f.realm, first.id).await.unwrap(),
        Some(first.clone()),
        "login events round-trip"
    );
    assert_eq!(
        outbox.get(f.realm, second.id).await.unwrap(),
        Some(second.clone()),
        "admin events round-trip"
    );
    assert_eq!(outbox.oldest().await.unwrap(), Some(at()));

    let now = at() + Duration::minutes(5);
    assert_eq!(
        event_ids(&outbox.due(now, ALL).await.unwrap()),
        [first.id, second.id],
        "due entries, waiting longest first"
    );
    assert_eq!(event_ids(&outbox.due(now, 1).await.unwrap()), [first.id]);

    let claimed = outbox
        .update(OutgoingEvent {
            sink: parse(OTHER_SINK),
            ..first.clone().attempting(at() + Duration::minutes(30))
        })
        .await
        .unwrap();
    assert_eq!(claimed.version, first.version + 1);
    assert_eq!(claimed.attempts, 1);
    assert_eq!(
        claimed.sink,
        parse::<ProviderId>(SINK),
        "the sink stays as enqueued"
    );
    assert_kind(
        outbox.update(first.clone().attempting(now)).await,
        ErrorKind::StaleVersion,
    );
    assert_eq!(
        event_ids(&outbox.due(now, ALL).await.unwrap()),
        [second.id],
        "a claimed entry waits for its next attempt"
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
        event_ids(&outbox.due(at() + Duration::hours(1), ALL).await.unwrap()),
        [later.id, first.id]
    );
    assert!(outbox.delete(f.realm, first.id).await.unwrap());
    assert_eq!(
        outbox.oldest().await.unwrap(),
        Some(later.created_at),
        "the oldest entry still queued"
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
    let foreign = outbox
        .enqueue(queued(SINK, login(other.context(), at())))
        .await
        .unwrap();
    assert!(tx.realms().delete(other.context()).await.unwrap());
    assert_eq!(outbox.get(other.context(), foreign.id).await.unwrap(), None);
    tx.commit().await.unwrap();
}
