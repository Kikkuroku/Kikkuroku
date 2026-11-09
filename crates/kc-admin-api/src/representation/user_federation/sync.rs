use std::num::NonZeroU32;
use std::time::Duration;

use kc_model::FederationSync;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Sync periods in seconds; a sync without one does not run on its own.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SyncRepresentation {
    /// Every user, deleting the copies of those the provider no longer has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_every_seconds: Option<NonZeroU32>,
    /// The users the provider changed within the period.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_every_seconds: Option<NonZeroU32>,
}

impl From<FederationSync> for SyncRepresentation {
    fn from(sync: FederationSync) -> Self {
        let seconds = |period: Option<Duration>| {
            period.and_then(|period| {
                u32::try_from(period.as_secs())
                    .ok()
                    .and_then(NonZeroU32::new)
            })
        };
        Self {
            full_every_seconds: seconds(sync.full_every),
            changed_every_seconds: seconds(sync.changed_every),
        }
    }
}

impl From<SyncRepresentation> for FederationSync {
    fn from(sync: SyncRepresentation) -> Self {
        let period = |seconds: Option<NonZeroU32>| {
            seconds.map(|seconds| Duration::from_secs(u64::from(seconds.get())))
        };
        Self {
            full_every: period(sync.full_every_seconds),
            changed_every: period(sync.changed_every_seconds),
        }
    }
}
