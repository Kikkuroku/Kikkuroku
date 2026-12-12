use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::serde_util;

/// How long a provider's word on a user stands while the user goes on using the sessions and
/// tokens they hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StatusChecks {
    /// The provider is asked about a user at most once in this time.
    #[serde(rename = "recheck_secs", with = "serde_util::secs")]
    pub recheck: Duration,
    /// How long the provider's last confirmation of a user stands while it cannot be reached.
    #[serde(rename = "grace_secs", with = "serde_util::secs")]
    pub grace: Duration,
}

impl StatusChecks {
    pub const DEFAULT_RECHECK: Duration = Duration::from_secs(300);
    pub const DEFAULT_GRACE: Duration = Duration::from_secs(900);
}

impl Default for StatusChecks {
    fn default() -> Self {
        Self {
            recheck: Self::DEFAULT_RECHECK,
            grace: Self::DEFAULT_GRACE,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn periods_are_stored_in_seconds() {
        let stored = serde_json::to_value(StatusChecks::default()).unwrap();
        assert_eq!(
            stored,
            serde_json::json!({"recheck_secs": 300, "grace_secs": 900})
        );
        assert_eq!(
            serde_json::from_value::<StatusChecks>(stored).unwrap(),
            StatusChecks::default()
        );
    }
}
