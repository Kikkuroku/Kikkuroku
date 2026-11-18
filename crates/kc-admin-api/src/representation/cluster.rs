use std::collections::BTreeMap;

use kc_model::{CheckStatus, InstanceId, InstanceReport, JobLease, JobName, Timestamp};
use schemars::JsonSchema;
use serde::Serialize;

/// The instances sharing the storage that reported recently, as they last reported. A load
/// balancer shows one instance at a time and the management port is out of a browser's reach;
/// this is every instance, each from its own report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ClusterRepresentation {
    pub instances: Vec<InstanceRepresentation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct InstanceRepresentation {
    pub id: InstanceId,
    /// The server's version: several during a rolling upgrade.
    pub version: String,
    pub started_at: Timestamp,
    /// Instances report after every health round; an older report means the instance stopped
    /// or lost its storage.
    pub reported_at: Timestamp,
    /// The readiness checks as the instance last ran them.
    pub checks: Vec<InstanceCheckRepresentation>,
    /// The periodic jobs whose lease it holds now.
    pub jobs: Vec<JobName>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct InstanceCheckRepresentation {
    pub name: String,
    pub status: CheckStatusRepresentation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatusRepresentation {
    Up,
    Degraded,
    Down,
}

impl ClusterRepresentation {
    /// `reports` with the jobs `leases` give their instances at `now`.
    pub(crate) fn of(reports: Vec<InstanceReport>, leases: &[JobLease], now: Timestamp) -> Self {
        let jobs: BTreeMap<InstanceId, Vec<JobName>> = leases
            .iter()
            .filter(|lease| !lease.expired(now))
            .fold(BTreeMap::new(), |held, lease| {
                let names = held
                    .get(&lease.holder)
                    .into_iter()
                    .flatten()
                    .cloned()
                    .chain([lease.job.clone()])
                    .collect();
                held.into_iter().chain([(lease.holder, names)]).collect()
            });
        Self {
            instances: reports
                .into_iter()
                .map(|report| InstanceRepresentation {
                    id: report.instance,
                    jobs: jobs.get(&report.instance).cloned().unwrap_or_default(),
                    version: report.version,
                    started_at: report.started_at,
                    reported_at: report.reported_at,
                    checks: report
                        .checks
                        .into_iter()
                        .map(|check| InstanceCheckRepresentation {
                            name: check.name,
                            status: match check.status {
                                CheckStatus::Up => CheckStatusRepresentation::Up,
                                CheckStatus::Degraded => CheckStatusRepresentation::Degraded,
                                CheckStatus::Down => CheckStatusRepresentation::Down,
                            },
                            detail: check.detail,
                        })
                        .collect(),
                })
                .collect(),
        }
    }
}
