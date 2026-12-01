//! Claiming queued entries (e-mails, events) for an attempt each.

use std::future::Future;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use futures::{Stream, StreamExt, future, stream};
use kc_model::Timestamp;
use kc_storage::{ErrorKind, StorageResult};
use tokio::time::Instant;

use crate::config::OutboxConfig;

/// Every retry waits this many times longer than the one before.
const BACKOFF_FACTOR: u32 = 2;
/// How often a round claims before it leaves the entries to the concurrent claimers it lost to.
const CLAIM_ATTEMPTS: u32 = 3;

/// Tenants whose entries a round delivers at the same time: a tenant whose deliveries are slow
/// holds one of these places, never the round.
pub(super) const TENANTS_AT_ONCE: usize = 8;

/// `claims` for as long as the tenant's share of a round lasts, the time between two rounds:
/// attempts already started end on their own, the entries after them wait for their retry.
pub(super) fn within_budget<T>(claims: Vec<T>, config: &OutboxConfig) -> impl Stream<Item = T> {
    let budget = Duration::from_secs(config.interval_secs.get());
    let started = Instant::now();
    stream::iter(claims).take_while(move |_| future::ready(started.elapsed() < budget))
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

/// Runs `claim`, a transaction claiming entries, again while it loses to a concurrent claimer
/// (`Conflict`), up to [`CLAIM_ATTEMPTS`] times; nothing is claimed when it keeps losing.
pub(super) async fn claiming<T, F>(claim: impl Fn() -> F) -> StorageResult<T>
where
    T: Default,
    F: Future<Output = StorageResult<T>>,
{
    for attempt in 1..=CLAIM_ATTEMPTS {
        match claim().await {
            Err(err) if err.kind() == ErrorKind::Conflict => {
                tracing::debug!(attempt, error = %err, "a concurrent claim came first");
            }
            claimed => return claimed,
        }
    }
    Ok(T::default())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use kc_storage::StorageError;

    use super::*;

    const RACED: &str = "could not serialize access due to concurrent update";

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

    #[tokio::test(start_paused = true)]
    async fn entries_are_handed_out_until_the_time_between_two_rounds_passed() {
        let config = OutboxConfig::default();
        let interval = Duration::from_secs(config.interval_secs.get());
        let handed: Vec<u32> = within_budget(vec![1, 2, 3], &config)
            .then(|entry| async move {
                tokio::time::sleep(interval / 2).await;
                entry
            })
            .collect()
            .await;
        assert_eq!(handed, [1, 2]);
    }

    #[tokio::test]
    async fn a_claim_lost_to_a_concurrent_one_is_made_again() {
        let calls = AtomicU32::new(0);
        let claimed: Vec<u32> = claiming(|| async {
            match calls.fetch_add(1, Ordering::Relaxed) {
                0 => Err(StorageError::conflict(RACED)),
                call => Ok(vec![call]),
            }
        })
        .await
        .unwrap();
        assert_eq!(claimed, [1]);
    }

    #[tokio::test]
    async fn a_round_that_keeps_losing_claims_nothing() {
        let calls = AtomicU32::new(0);
        let claimed: Vec<u32> = claiming(|| async {
            calls.fetch_add(1, Ordering::Relaxed);
            Err(StorageError::conflict(RACED))
        })
        .await
        .unwrap();
        assert_eq!(claimed, Vec::<u32>::new());
        assert_eq!(calls.load(Ordering::Relaxed), CLAIM_ATTEMPTS);
    }

    #[tokio::test]
    async fn other_failures_end_the_round() {
        let failed = claiming(|| async {
            Err::<Vec<u32>, _>(StorageError::unavailable(std::io::Error::other("down")))
        })
        .await
        .unwrap_err();
        assert_eq!(failed.kind(), ErrorKind::Unavailable);
    }
}
