//! What the instances sharing a storage report of themselves, for operators to see the cluster.

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::ids::InstanceId;

/// An instance's last report of itself: its build, when it started, and its readiness checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstanceReport {
    pub instance: InstanceId,
    /// The server's version, e.g. `0.1.1`.
    pub version: String,
    pub started_at: Timestamp,
    pub reported_at: Timestamp,
    pub checks: Vec<InstanceCheck>,
}

/// A readiness check as the instance last ran it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstanceCheck {
    pub name: String,
    pub status: CheckStatus,
    /// Why the check is not up.
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Up,
    /// Working, with a problem worth a look.
    Degraded,
    Down,
}
