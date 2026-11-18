//! The instance's report of itself in the storage, where operators see the cluster (the admin
//! API's `cluster`): written after every health round.

use std::sync::Arc;

use chrono::{TimeDelta, Utc};
use kc_model::{CheckStatus, InstanceCheck, InstanceId, InstanceReport, Timestamp};
use kc_storage::{StorageResult, Store};

use super::monitor::CHECK_TIMEOUT;
use super::report::{HealthReport, Status};

/// The server's version, as instances report it.
const VERSION: &str = env!("CARGO_PKG_VERSION");
/// How long the reports of instances that stopped reporting are kept.
const KEPT_FOR: TimeDelta = TimeDelta::hours(1);

/// Writes this instance's reports.
#[derive(Debug, Clone)]
pub struct InstanceReporter {
    store: Arc<dyn Store>,
    instance: InstanceId,
    started_at: Timestamp,
}

impl InstanceReporter {
    pub fn new(store: Arc<dyn Store>, instance: InstanceId, started_at: Timestamp) -> Self {
        Self {
            store,
            instance,
            started_at,
        }
    }

    /// Stores `health` as the instance's report in the background, for at most a check's
    /// timeout, so a round never waits for it. A report that fails is logged; the next round
    /// sends another.
    pub(super) fn report(&self, health: &HealthReport) {
        let report = InstanceReport {
            instance: self.instance,
            version: VERSION.to_owned(),
            started_at: self.started_at,
            reported_at: Utc::now(),
            checks: health
                .checks()
                .iter()
                .map(|check| InstanceCheck {
                    name: check.name().to_owned(),
                    status: match check.status() {
                        Status::Up => CheckStatus::Up,
                        Status::Degraded => CheckStatus::Degraded,
                        Status::Down => CheckStatus::Down,
                    },
                    detail: check.reason().map(str::to_owned),
                })
                .collect(),
        };
        let store = Arc::clone(&self.store);
        tokio::spawn(async move {
            match tokio::time::timeout(CHECK_TIMEOUT, stored(store.as_ref(), report)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::debug!(%error, "the instance report was not stored"),
                Err(_) => tracing::debug!("the instance report timed out"),
            }
        });
    }
}

/// `report` stored, and the reports of instances silent for [`KEPT_FOR`] deleted.
async fn stored(store: &dyn Store, report: InstanceReport) -> StorageResult<()> {
    let forgotten = report
        .reported_at
        .checked_sub_signed(KEPT_FOR)
        .unwrap_or(report.reported_at);
    let sys = store.begin_system().await?;
    sys.instance_reports().put(report).await?;
    sys.instance_reports().purge(forgotten).await?;
    sys.commit().await
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use kc_storage_memory::MemoryStore;

    use super::*;
    use crate::health::report::{CheckReport, Gate};

    #[tokio::test]
    async fn every_round_stores_the_instance_s_report() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let instance = InstanceId::generate();
        let reporter = InstanceReporter::new(Arc::clone(&store), instance, Utc::now());
        reporter.report(&HealthReport::of(vec![CheckReport::down(
            "storage",
            Gate::Readiness,
            "unavailable".to_owned(),
        )]));
        let stored = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let sys = store.begin_system().await.unwrap();
                let reports = sys
                    .instance_reports()
                    .list(Utc::now() - TimeDelta::minutes(1))
                    .await
                    .unwrap();
                sys.rollback().await.unwrap();
                if let Some(report) = reports.into_iter().next() {
                    break report;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(stored.instance, instance);
        assert_eq!(stored.version, VERSION);
        assert_eq!(
            stored.checks,
            [InstanceCheck {
                name: "storage".to_owned(),
                status: CheckStatus::Down,
                detail: Some("unavailable".to_owned()),
            }]
        );
    }
}
