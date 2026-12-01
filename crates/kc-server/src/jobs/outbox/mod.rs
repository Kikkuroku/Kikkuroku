mod delivery;
mod settling;

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use futures::{StreamExt, TryStreamExt, stream};
use kc_core::EventPublisher;
use kc_email::SenderSource;
use kc_model::{Tenant, Timestamp};
use kc_storage::{Page, StorageResult, Store};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::IntervalStream;
use tokio_util::sync::CancellationToken;

use super::claims::{TENANTS_AT_ONCE, claiming, within_budget};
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
            sent: self.sent.saturating_add(other.sent),
            retried: self.retried.saturating_add(other.retried),
            given_up: self.given_up.saturating_add(other.given_up),
        }
    }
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

    /// Sends the due e-mails of every tenant, several tenants at a time; a tenant whose storage
    /// fails is skipped until the next round.
    pub async fn round(&self) -> StorageResult<OutboxRound> {
        let sys = self.store.begin_system().await?;
        let tenants = sys.tenants().list(Page::ALL).await?;
        sys.rollback().await?;
        Ok(stream::iter(tenants)
            .map(|tenant| async move {
                self.tenant_round(&tenant, Utc::now())
                    .await
                    .unwrap_or_else(|err| {
                        tracing::warn!(tenant = %tenant.name, error = %err, "sending queued e-mails failed");
                        OutboxRound::default()
                    })
            })
            .buffer_unordered(TENANTS_AT_ONCE)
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
        let claims = claiming(|| self.claim(tenant, now)).await?;
        within_budget(claims, &self.config)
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
}
