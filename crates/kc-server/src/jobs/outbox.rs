use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use futures::{StreamExt, TryStreamExt, stream};
use kc_core::{Dispatch, EventPublisher};
use kc_email::{Content, Email, EmailError, HeaderText, Mailbox, SenderSource};
use kc_model::realm::SmtpSettings;
use kc_model::{
    EventId, EventKind, LoginEvent, OutgoingEmail, Realm, RealmId, RealmScoped, Tenant, Timestamp,
};
use kc_storage::{ErrorKind, Page, StorageResult, Store, TenantTransaction};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::IntervalStream;
use tokio_util::sync::CancellationToken;

use crate::config::OutboxConfig;
use crate::state::AppState;
use crate::telemetry::{self, OutboxOutcome};

/// What the job records about the e-mails it gives up on.
mod vocabulary {
    /// The error of the event, as Keycloak names failed sends.
    pub(super) const SEND_FAILED: &str = "email_send_failed";
    pub(super) const EMAIL: &str = "email";
    pub(super) const ATTEMPTS: &str = "attempts";
    pub(super) const REASON: &str = "reason";
    pub(super) const NO_SETTINGS: &str = "the realm has no mail settings";
}

/// Every retry waits this many times longer than the one before.
const BACKOFF_FACTOR: u32 = 2;

/// Wakes the outbox job, e.g. once a request that queued e-mails committed; clones wake the
/// same job.
#[derive(Debug, Clone, Default)]
pub struct OutboxWaker(Arc<Notify>);

impl OutboxWaker {
    pub fn wake(&self) {
        self.0.notify_one();
    }
}

/// Sends the e-mails the outbox holds through their realm's mail settings as they are when the
/// e-mail goes out, at least once each.
#[derive(Clone)]
pub struct OutboxJob {
    store: Arc<dyn Store>,
    senders: Arc<dyn SenderSource>,
    events: EventPublisher,
    config: OutboxConfig,
}

/// What a round did with the e-mails it took.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutboxRound {
    pub sent: u64,
    /// Failed, to be tried again later.
    pub retried: u64,
    /// Failed for good, or too often; recorded as `SendEmail` events.
    pub given_up: u64,
}

impl OutboxJob {
    /// The job with the state's store, senders, event listeners and outbox settings.
    pub fn for_state(state: &AppState) -> Self {
        Self {
            store: state.shared_store(),
            senders: Arc::clone(&state.oidc().senders),
            events: state.events().clone(),
            config: state.config().jobs.outbox.clone(),
        }
    }

    /// Runs rounds every `interval_secs` and whenever `waker` wakes the job, until `shutdown`
    /// is cancelled.
    pub fn spawn(self, waker: OutboxWaker, shutdown: CancellationToken) -> JoinHandle<()> {
        let ticks = IntervalStream::new(tokio::time::interval(Duration::from_secs(
            self.config.interval_secs.get(),
        )))
        .map(drop);
        let woken = stream::unfold(waker, |waker| async move {
            waker.0.notified().await;
            Some(((), waker))
        });
        tokio::spawn(async move {
            stream::select(ticks, woken)
                .take_until(shutdown.cancelled_owned())
                .for_each(|()| self.logged_round())
                .await;
        })
    }

    /// Sends the due e-mails of every tenant; a tenant whose storage fails is skipped until
    /// the next round.
    pub async fn round(&self) -> StorageResult<OutboxRound> {
        let sys = self.store.begin_system().await?;
        let tenants = sys.tenants().list(Page::ALL).await?;
        sys.rollback().await?;
        Ok(stream::iter(tenants)
            .then(|tenant| async move {
                self.tenant_round(&tenant, Utc::now())
                    .await
                    .unwrap_or_else(|err| {
                        tracing::warn!(tenant = %tenant.name, error = %err, "sending queued e-mails failed");
                        OutboxRound::default()
                    })
            })
            .fold(OutboxRound::default(), |total, round| async move {
                total.and(round)
            })
            .await)
    }

    async fn logged_round(&self) {
        match self.round().await {
            Ok(round) if round != OutboxRound::default() => {
                tracing::debug!(?round, "sent queued e-mails");
            }
            Ok(_) => {}
            Err(err) => tracing::warn!(error = %err, "sending queued e-mails failed"),
        }
    }

    async fn tenant_round(&self, tenant: &Tenant, now: Timestamp) -> StorageResult<OutboxRound> {
        let claims = self.claim(tenant, now).await?;
        stream::iter(claims)
            .map(|claim| async move {
                let outcome = self.attempt(&claim).await;
                self.settle(tenant, claim, outcome, now).await
            })
            .buffer_unordered(self.config.concurrency.get())
            .try_fold(OutboxRound::default(), |total, outcome| async move {
                telemetry::outbox_email(outcome);
                Ok(total.and(OutboxRound::of(outcome)))
            })
            .await
    }

    /// Takes the tenant's due e-mails for an attempt each, committed before anything is sent;
    /// those another instance took first are left to it.
    async fn claim(&self, tenant: &Tenant, now: Timestamp) -> StorageResult<Vec<Claim>> {
        let tx = self.store.begin(tenant.context()).await?;
        let due = tx
            .outgoing_emails()
            .due(now, self.config.batch.get())
            .await?;
        if due.is_empty() {
            tx.rollback().await?;
            return Ok(Vec::new());
        }
        let realms: BTreeMap<RealmId, Realm> = tx
            .realms()
            .list()
            .await?
            .into_iter()
            .map(|realm| (realm.id, realm))
            .collect();
        let outbox = tx.outgoing_emails();
        let claimed: Vec<OutgoingEmail> = stream::iter(due)
            .then(|email| {
                let retry = retry_at(&self.config, now, email.attempts);
                outbox.update(email.attempting(retry))
            })
            .filter_map(|claimed| async move { taken(claimed).transpose() })
            .try_collect()
            .await?;
        tx.commit().await?;
        Ok(claimed
            .into_iter()
            .filter_map(|email| {
                realms
                    .get(&email.realm_id)
                    .cloned()
                    .map(|realm| Claim { email, realm })
            })
            .collect())
    }

    /// Sends `claim`'s e-mail through its realm's mail settings.
    async fn attempt(&self, claim: &Claim) -> Result<(), Failure> {
        let settings = claim.realm.email.as_ref().ok_or(Failure::Unconfigured)?;
        let sender = self.senders.sender(settings).map_err(Failure::Email)?;
        sender
            .send(&message(settings, &claim.email))
            .await
            .map_err(Failure::Email)
    }

    /// Removes a sent e-mail, keeps a failed one for its retry or gives it up, in a
    /// transaction of its own.
    async fn settle(
        &self,
        tenant: &Tenant,
        claim: Claim,
        outcome: Result<(), Failure>,
        now: Timestamp,
    ) -> StorageResult<OutboxOutcome> {
        let tx = self.store.begin(tenant.context()).await?;
        let Claim { email, realm } = claim;
        let (settled, dispatch) = match outcome {
            Ok(()) => {
                tx.outgoing_emails()
                    .delete(email.realm_context(), email.id)
                    .await?;
                (OutboxOutcome::Sent, None)
            }
            Err(failure) if failure.transient() && email.attempts < self.config.attempts.get() => {
                let kept = tx
                    .outgoing_emails()
                    .update(email.failed(failure.reason()))
                    .await;
                taken(kept)?;
                (OutboxOutcome::Retried, None)
            }
            Err(failure) => {
                let dispatch = self
                    .give_up(tx.as_ref(), &realm, email, &failure, now)
                    .await?;
                (OutboxOutcome::GivenUp, Some(dispatch))
            }
        };
        tx.commit().await?;
        if let Some(dispatch) = dispatch {
            dispatch.send().await;
        }
        Ok(settled)
    }

    /// Removes `email` and records that it never went out.
    async fn give_up(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        email: OutgoingEmail,
        failure: &Failure,
        now: Timestamp,
    ) -> StorageResult<Dispatch> {
        let reason = failure.reason();
        tracing::warn!(
            realm = %realm.name,
            attempts = email.attempts,
            error = %reason,
            "an e-mail was given up"
        );
        tx.outgoing_emails()
            .delete(email.realm_context(), email.id)
            .await?;
        let event = LoginEvent::new(
            EventId::generate(),
            realm.context(),
            EventKind::SendEmail,
            now,
        )
        .failed(vocabulary::SEND_FAILED)
        .with_detail(vocabulary::EMAIL, email.to.as_str())
        .with_detail(vocabulary::ATTEMPTS, email.attempts.to_string())
        .with_detail(vocabulary::REASON, reason);
        self.events.record_login(tx, realm, event).await
    }
}

impl fmt::Debug for OutboxJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboxJob")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl OutboxRound {
    fn of(outcome: OutboxOutcome) -> Self {
        let one = |kind| u64::from(outcome == kind);
        Self {
            sent: one(OutboxOutcome::Sent),
            retried: one(OutboxOutcome::Retried),
            given_up: one(OutboxOutcome::GivenUp),
        }
    }

    fn and(self, other: Self) -> Self {
        Self {
            sent: self.sent + other.sent,
            retried: self.retried + other.retried,
            given_up: self.given_up + other.given_up,
        }
    }
}

/// An e-mail this instance took for an attempt, with its realm as it is now.
struct Claim {
    email: OutgoingEmail,
    realm: Realm,
}

/// Why an attempt failed.
enum Failure {
    /// The realm's mail settings were removed after the e-mail was queued.
    Unconfigured,
    Email(EmailError),
}

impl Failure {
    fn transient(&self) -> bool {
        match self {
            Self::Unconfigured => false,
            Self::Email(err) => err.is_transient(),
        }
    }

    fn reason(&self) -> String {
        match self {
            Self::Unconfigured => vocabulary::NO_SETTINGS.to_owned(),
            Self::Email(err) => err.to_string(),
        }
    }
}

/// When the attempt after `attempts` earlier ones may start, should this one fail: the backoff
/// doubles with every attempt up to its maximum.
pub(super) fn retry_at(config: &OutboxConfig, now: Timestamp, attempts: u32) -> Timestamp {
    let wait = config
        .backoff_secs
        .saturating_mul(u64::from(BACKOFF_FACTOR.saturating_pow(attempts)))
        .min(config.max_backoff_secs);
    TimeDelta::from_std(Duration::from_secs(wait))
        .ok()
        .and_then(|wait| now.checked_add_signed(wait))
        .unwrap_or(DateTime::<Utc>::MAX_UTC)
}

/// The updated entry, or `None` when another instance changed it first.
pub(super) fn taken<T>(updated: StorageResult<T>) -> StorageResult<Option<T>> {
    match updated {
        Ok(entry) => Ok(Some(entry)),
        Err(err) if err.kind() == ErrorKind::StaleVersion => Ok(None),
        Err(err) => Err(err),
    }
}

/// `email` as `settings` send it now.
fn message(settings: &SmtpSettings, email: &OutgoingEmail) -> Email {
    Email::from_realm(
        settings,
        Mailbox::new(email.to.clone()),
        Content {
            subject: HeaderText::new(email.subject.expose()),
            text: email.text.expose().to_owned(),
            html: email.html.expose().to_owned(),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_wait_twice_as_long_each_time_up_to_the_maximum() {
        let config = OutboxConfig {
            backoff_secs: 60,
            max_backoff_secs: 300,
            ..OutboxConfig::default()
        };
        let now = Utc::now();
        let waits: Vec<i64> = [0, 1, 2, 3, u32::MAX]
            .into_iter()
            .map(|attempts| (retry_at(&config, now, attempts) - now).num_seconds())
            .collect();
        assert_eq!(waits, [60, 120, 240, 300, 300]);
    }

    #[test]
    fn huge_backoffs_end_at_the_last_timestamp() {
        let config = OutboxConfig {
            backoff_secs: u64::MAX,
            max_backoff_secs: u64::MAX,
            ..OutboxConfig::default()
        };
        assert_eq!(retry_at(&config, Utc::now(), 1), DateTime::<Utc>::MAX_UTC);
    }
}
