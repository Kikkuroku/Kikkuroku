//! The outbox job: sending, retries and giving up.

use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use chrono::{TimeDelta, Utc};
use kc_email::testkit::{FAILURE, FailingSender, RecordingSender};
use kc_email::{EmailErrorKind, SenderSource};
use kc_model::realm::{EventSettings, LoginEventStorage, SmtpEncryption, SmtpSettings};
use kc_model::{
    EventKind, LoginEvent, OutgoingEmail, OutgoingEmailId, Realm, RealmId, Tenant, TenantId,
    Timestamp,
};
use kc_server::config::{JobsConfig, OutboxConfig, StorageConfig};
use kc_server::jobs::{OutboxJob, OutboxRound};
use kc_server::{AppState, OidcServices, ServerConfig, open_store};
use kc_storage::{LoginEventQuery, Page, Store};

const TENANT: &str = "acme";
const REALM: &str = "main";
const SMTP_HOST: &str = "smtp.example";
const SMTP_PORT: u16 = 587;
const FROM: &str = "noreply@example.com";
const TO: &str = "jane@example.com";
const SUBJECT: &str = "Hello";
const TEXT: &str = "Hello, Jane.";
const HTML: &str = "<p>Hello, Jane.</p>";
const SEND_FAILED: &str = "email_send_failed";
const EMAIL_DETAIL: &str = "email";
const BACKOFF_SECS: u64 = 60;

struct Outbox {
    store: Arc<dyn Store>,
    tenant: Tenant,
    realm: Realm,
    job: OutboxJob,
}

fn smtp_settings() -> SmtpSettings {
    SmtpSettings {
        host: SMTP_HOST.to_owned(),
        port: SMTP_PORT,
        encryption: SmtpEncryption::StartTls,
        auth: None,
        from: kc_model::Email::parse(FROM).unwrap(),
        from_display_name: None,
        reply_to: None,
        envelope_from: None,
    }
}

/// `acme/main` with mail settings and stored login events, sending through `senders`.
async fn outbox(senders: Arc<dyn SenderSource>, attempts: u32) -> Outbox {
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
    let now = Utc::now();
    let sys = store.begin_system().await.unwrap();
    let tenant = sys
        .tenants()
        .create(Tenant::new(
            TenantId::generate(),
            TENANT.parse().unwrap(),
            now,
        ))
        .await
        .unwrap();
    sys.commit().await.unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    let realm = Realm::new(
        RealmId::generate(),
        tenant.context(),
        REALM.parse().unwrap(),
    );
    let realm = tx
        .realms()
        .create(Realm {
            email: Some(smtp_settings()),
            events: EventSettings {
                login_events: Some(LoginEventStorage::default()),
                ..realm.events.clone()
            },
            ..realm
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let config = ServerConfig {
        jobs: JobsConfig {
            outbox: OutboxConfig {
                attempts: NonZeroU32::new(attempts).unwrap(),
                backoff_secs: BACKOFF_SECS,
                ..OutboxConfig::default()
            },
            ..JobsConfig::default()
        },
        ..ServerConfig::default()
    };
    let state = AppState::new(Arc::clone(&store), config).with_oidc(OidcServices {
        senders,
        ..OidcServices::default()
    });
    Outbox {
        job: OutboxJob::for_state(&state),
        store,
        tenant,
        realm,
    }
}

impl Outbox {
    async fn enqueue(&self, at: Timestamp) -> OutgoingEmail {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let email = tx
            .outgoing_emails()
            .enqueue(OutgoingEmail::new(
                OutgoingEmailId::generate(),
                self.realm.context(),
                kc_model::Email::parse(TO).unwrap(),
                SUBJECT,
                TEXT,
                HTML,
                at,
            ))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        email
    }

    async fn stored(&self, email: &OutgoingEmail) -> Option<OutgoingEmail> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let stored = tx
            .outgoing_emails()
            .get(self.realm.context(), email.id)
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        stored
    }

    async fn update_realm(&self, realm: Realm) {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        tx.realms().update(realm).await.unwrap();
        tx.commit().await.unwrap();
    }

    async fn send_email_events(&self) -> Vec<LoginEvent> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let events = tx
            .events()
            .login_events(
                self.realm.context(),
                &LoginEventQuery {
                    kinds: [EventKind::SendEmail].into(),
                    ..LoginEventQuery::default()
                },
                Page::ALL,
            )
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        events
    }
}

fn round(sent: u64, retried: u64, given_up: u64) -> OutboxRound {
    OutboxRound {
        sent,
        retried,
        given_up,
    }
}

#[tokio::test]
async fn queued_emails_go_out_once_through_the_realms_settings() {
    let recording = RecordingSender::new();
    let outbox = outbox(Arc::new(recording.clone()), 1).await;
    let now = Utc::now();
    let first = outbox.enqueue(now).await;
    outbox.enqueue(now).await;
    let later = outbox.enqueue(now + TimeDelta::hours(1)).await;

    assert_eq!(outbox.job.round().await.unwrap(), round(2, 0, 0));
    assert_eq!(outbox.job.round().await.unwrap(), round(0, 0, 0));
    let sent = recording.sent();
    assert_eq!(sent.len(), 2);
    let email = &sent[0];
    assert_eq!(email.from.address.as_str(), FROM);
    assert_eq!(email.to.address.as_str(), TO);
    assert_eq!(email.content.subject.as_str(), SUBJECT);
    assert_eq!(email.content.text, TEXT);
    assert_eq!(email.content.html, HTML);
    assert_eq!(outbox.stored(&first).await, None);
    assert!(outbox.stored(&later).await.is_some());
}

#[tokio::test]
async fn transient_failures_wait_for_their_retry() {
    let outbox = outbox(Arc::new(FailingSender::new(EmailErrorKind::Unavailable)), 3).await;
    let before = Utc::now();
    let email = outbox.enqueue(before).await;

    assert_eq!(outbox.job.round().await.unwrap(), round(0, 1, 0));
    let kept = outbox.stored(&email).await.unwrap();
    assert_eq!(kept.attempts, 1);
    assert_eq!(kept.last_error.as_deref(), Some(FAILURE));
    assert!(
        kept.next_attempt_at
            >= before + TimeDelta::from_std(Duration::from_secs(BACKOFF_SECS)).unwrap()
    );
    assert_eq!(outbox.job.round().await.unwrap(), round(0, 0, 0));
    assert_eq!(outbox.send_email_events().await, Vec::new());
}

#[tokio::test]
async fn the_last_attempt_gives_the_email_up_with_an_event() {
    let outbox = outbox(Arc::new(FailingSender::new(EmailErrorKind::Timeout)), 1).await;
    let email = outbox.enqueue(Utc::now()).await;

    assert_eq!(outbox.job.round().await.unwrap(), round(0, 0, 1));
    assert_eq!(outbox.stored(&email).await, None);
    let events = outbox.send_email_events().await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].error.as_deref(), Some(SEND_FAILED));
    assert_eq!(
        events[0].details.get(EMAIL_DETAIL).map(String::as_str),
        Some(TO)
    );
}

#[tokio::test]
async fn permanent_failures_give_the_email_up_at_once() {
    let outbox = outbox(Arc::new(FailingSender::new(EmailErrorKind::Rejected)), 8).await;
    let email = outbox.enqueue(Utc::now()).await;

    assert_eq!(outbox.job.round().await.unwrap(), round(0, 0, 1));
    assert_eq!(outbox.stored(&email).await, None);
    assert_eq!(outbox.send_email_events().await.len(), 1);
}

#[tokio::test]
async fn emails_of_realms_without_mail_settings_are_given_up() {
    let recording = RecordingSender::new();
    let outbox = outbox(Arc::new(recording.clone()), 8).await;
    outbox.enqueue(Utc::now()).await;
    outbox
        .update_realm(Realm {
            email: None,
            ..outbox.realm.clone()
        })
        .await;

    assert_eq!(outbox.job.round().await.unwrap(), round(0, 0, 1));
    assert_eq!(recording.sent(), Vec::new());
}
