//! Health of the instance: whether it lives, started and is ready for requests.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use futures::future::join_all;
use kc_model::ProviderId;
use kc_storage::{Page, Store};
use serde::Serialize;

/// The longest a readiness check may take before it counts as failed.
const CHECK_TIMEOUT: Duration = Duration::from_secs(5);

/// Names and reasons in health answers.
mod vocabulary {
    pub(super) const STORAGE: &str = "storage";
    pub(super) const SERVING: &str = "serving";
    pub(super) const SHUTTING_DOWN: &str = "shutting down";
    pub(super) const TIMED_OUT: &str = "timed out";
    pub(super) const UNAVAILABLE: &str = "unavailable";
}

/// A dependency the instance needs to answer requests, e.g. its storage or a directory.
#[async_trait]
pub trait HealthCheck: Send + Sync {
    /// Fails with why the dependency does not answer.
    async fn check(&self) -> Result<(), String>;
}

struct StorageCheck(Arc<dyn Store>);

const PROBE: Page = Page::new(0, 1);

#[async_trait]
impl HealthCheck for StorageCheck {
    async fn check(&self) -> Result<(), String> {
        let unavailable = |_| vocabulary::UNAVAILABLE.to_owned();
        let tx = self.0.begin_system().await.map_err(unavailable)?;
        tx.tenants().list(PROBE).await.map_err(unavailable)?;
        tx.rollback().await.map_err(unavailable)
    }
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub(crate) enum Status {
    Up,
    Down,
}

/// What one check found.
#[derive(Debug, Serialize)]
pub(crate) struct CheckReport {
    name: String,
    status: Status,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

impl CheckReport {
    fn of(name: &str, outcome: Result<(), String>) -> Self {
        Self {
            name: name.to_owned(),
            status: if outcome.is_ok() {
                Status::Up
            } else {
                Status::Down
            },
            reason: outcome.err(),
        }
    }
}

/// The instance's health: up when every check is.
#[derive(Debug, Serialize)]
pub(crate) struct HealthReport {
    pub(crate) status: Status,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    checks: Vec<CheckReport>,
}

impl HealthReport {
    /// Up, with nothing checked.
    pub(crate) const UP: Self = Self {
        status: Status::Up,
        checks: Vec::new(),
    };

    fn of(checks: Vec<CheckReport>) -> Self {
        let status = if checks.iter().all(|check| check.status == Status::Up) {
            Status::Up
        } else {
            Status::Down
        };
        Self { status, checks }
    }
}

/// The readiness checks: the storage's, the extensions', and whether the instance drains.
pub(crate) struct Readiness<'a> {
    pub(crate) store: Arc<dyn Store>,
    pub(crate) checks: &'a [(ProviderId, Arc<dyn HealthCheck>)],
    pub(crate) draining: &'a Draining,
}

impl Readiness<'_> {
    /// Runs every check at once, each within [`CHECK_TIMEOUT`].
    pub(crate) async fn report(&self) -> HealthReport {
        let storage: Arc<dyn HealthCheck> = Arc::new(StorageCheck(Arc::clone(&self.store)));
        let named = [(vocabulary::STORAGE, &storage)].into_iter().chain(
            self.checks
                .iter()
                .map(|(name, check)| (name.as_str(), check)),
        );
        let checked = join_all(named.map(|(name, check)| async move {
            let outcome = tokio::time::timeout(CHECK_TIMEOUT, check.check())
                .await
                .unwrap_or_else(|_| Err(vocabulary::TIMED_OUT.to_owned()));
            CheckReport::of(name, outcome)
        }))
        .await;
        let serving = CheckReport::of(
            vocabulary::SERVING,
            if self.draining.started() {
                Err(vocabulary::SHUTTING_DOWN.to_owned())
            } else {
                Ok(())
            },
        );
        HealthReport::of(checked.into_iter().chain([serving]).collect())
    }
}
