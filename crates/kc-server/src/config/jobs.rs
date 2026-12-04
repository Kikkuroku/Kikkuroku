use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::defaults;

/// The background jobs. Instances share them through the database: none of them is special.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct JobsConfig {
    /// Seconds between purges of what has expired: sessions, codes, login failures, and events
    /// past their realm's retention.
    pub purge_interval_secs: NonZeroU64,
    /// Seconds between looks for user federation providers due for a sync.
    pub federation_sync_interval_secs: NonZeroU64,
    /// The longest one user federation sync runs, in seconds, however long its provider's
    /// period is. A full sync of a very large directory needs more.
    pub federation_sync_max_run_secs: NonZeroU64,
    /// The job that sends queued e-mails.
    pub outbox: OutboxConfig,
    /// The job that delivers queued events to their sinks.
    pub events: OutboxConfig,
}

impl Default for JobsConfig {
    fn default() -> Self {
        Self {
            purge_interval_secs: defaults::PURGE_INTERVAL_SECS,
            federation_sync_interval_secs: defaults::FEDERATION_SYNC_INTERVAL_SECS,
            federation_sync_max_run_secs: defaults::FEDERATION_SYNC_MAX_RUN_SECS,
            outbox: OutboxConfig::default(),
            events: OutboxConfig::default(),
        }
    }
}

/// How an outbox job delivers what is queued.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct OutboxConfig {
    /// Seconds between rounds when no request wakes the job earlier.
    pub interval_secs: NonZeroU64,
    /// Entries taken per tenant and round.
    pub batch: NonZeroUsize,
    /// Entries of one tenant delivered at the same time.
    pub concurrency: NonZeroUsize,
    /// Attempts per entry, the first included. Only failures that may pass are retried.
    pub attempts: NonZeroU32,
    /// Wait before the first retry; every further retry waits twice as long. An entry still
    /// being delivered is due again after it, so it exceeds the time a delivery may take.
    pub backoff_secs: u64,
    /// The longest wait between two attempts.
    pub max_backoff_secs: u64,
}

impl Default for OutboxConfig {
    fn default() -> Self {
        Self {
            interval_secs: defaults::OUTBOX_INTERVAL_SECS,
            batch: defaults::OUTBOX_BATCH,
            concurrency: defaults::OUTBOX_CONCURRENCY,
            attempts: defaults::OUTBOX_ATTEMPTS,
            backoff_secs: defaults::OUTBOX_BACKOFF_SECS,
            max_backoff_secs: defaults::OUTBOX_MAX_BACKOFF_SECS,
        }
    }
}
