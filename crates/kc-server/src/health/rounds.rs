use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwapOption;
use tokio::time::Instant;

/// A finished round of a background job, and how long its oldest work had waited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Round {
    pub ended: Instant,
    pub lag: Duration,
}

/// The latest round of a job, shared with the health monitor.
#[derive(Debug, Clone, Default)]
pub struct Rounds(Arc<ArcSwapOption<Round>>);

impl Rounds {
    pub fn record(&self, round: Round) {
        self.0.store(Some(Arc::new(round)));
    }

    pub fn latest(&self) -> Option<Round> {
        self.0.load().as_deref().copied()
    }
}
