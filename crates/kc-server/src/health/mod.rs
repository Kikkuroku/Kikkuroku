//! Health of the instance: whether it lives, started and is ready for requests.
//!
//! A [`HealthMonitor`] probes in the background and publishes to a [`HealthBoard`]; probes
//! read the board and never reach the storage themselves.

mod board;
mod checks;
mod clock;
mod instance;
mod monitor;
mod report;
mod rounds;
mod vocabulary;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;

pub use self::board::{HealthBoard, stalled};
pub use self::clock::{ClockSkew, DatabaseClock, StorageClock};
pub use self::instance::InstanceReporter;
pub use self::monitor::HealthMonitor;
pub use self::report::{CheckReport, Gate, HealthReport, Status};
pub use self::rounds::{Round, Rounds};

/// A dependency the instance needs to answer requests, e.g. its storage or a directory.
#[async_trait]
pub trait HealthCheck: Send + Sync {
    /// Fails with why the dependency does not answer.
    async fn check(&self) -> Result<(), String>;
}

/// Whether the instance is shutting down; readiness fails from then on.
#[derive(Debug, Clone, Default)]
pub struct Draining(Arc<AtomicBool>);

impl Draining {
    pub fn start(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    pub fn started(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }

    /// The live check of draining, gating readiness.
    pub(crate) fn report(&self) -> CheckReport {
        CheckReport::of(
            vocabulary::SERVING,
            Gate::Readiness,
            if self.started() {
                Err(vocabulary::SHUTTING_DOWN.to_owned())
            } else {
                Ok(())
            },
        )
    }
}

/// Whether health answers say why checks fail; only listeners operators reach do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reasons {
    Shown,
    Hidden,
}

impl Reasons {
    pub(crate) fn apply(self, report: HealthReport) -> HealthReport {
        match self {
            Self::Shown => report,
            Self::Hidden => report.without_reasons(),
        }
    }
}

/// The latest report with draining checked now; down until the monitor reported once.
pub(crate) fn readiness(board: &HealthBoard, draining: &Draining) -> HealthReport {
    board
        .report()
        .unwrap_or_else(|| {
            HealthReport::of(vec![CheckReport::down(
                vocabulary::MONITOR,
                Gate::Readiness,
                vocabulary::NO_REPORT.to_owned(),
            )])
        })
        .with(draining.report())
}

/// Down only when the monitor stopped reporting.
pub(crate) fn liveness(board: &HealthBoard, interval: std::time::Duration) -> HealthReport {
    HealthReport::of(vec![CheckReport::of(
        vocabulary::MONITOR,
        Gate::Readiness,
        if stalled(
            board.touched(),
            tokio::time::Instant::now(),
            interval,
            monitor::CHECK_TIMEOUT,
        ) {
            Err(vocabulary::STOPPED.to_owned())
        } else {
            Ok(())
        },
    )])
}
