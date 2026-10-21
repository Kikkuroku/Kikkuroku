use std::num::NonZeroU32;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::serde_util;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BruteForceProtection {
    #[default]
    Disabled,
    Enabled(BruteForcePolicy),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BruteForcePolicy {
    pub lockout: Lockout,
    pub backoff: Backoff,
    /// Failures before the account is locked.
    pub failure_factor: NonZeroU32,
    #[serde(with = "serde_util::secs")]
    pub wait_increment: Duration,
    #[serde(with = "serde_util::secs")]
    pub max_wait: Duration,
    /// Two failures closer than this count as a "quick login" ...
    #[serde(with = "serde_util::millis")]
    pub quick_login_check: Duration,
    /// ... and lock the account for at least this long.
    #[serde(with = "serde_util::secs")]
    pub min_quick_login_wait: Duration,
    /// The failure counter resets after this much time without failures.
    #[serde(with = "serde_util::secs")]
    pub failure_reset: Duration,
    /// Failures of a second factor tolerated before lockout; `None` = not counted.
    pub max_second_factor_failures: Option<NonZeroU32>,
}

impl Default for BruteForcePolicy {
    fn default() -> Self {
        Self {
            lockout: Lockout::Temporary,
            backoff: Backoff::Multiplicative,
            failure_factor: NonZeroU32::new(30).expect("non-zero literal"),
            wait_increment: Duration::from_secs(60),
            max_wait: Duration::from_secs(15 * 60),
            quick_login_check: Duration::from_millis(1000),
            min_quick_login_wait: Duration::from_secs(60),
            failure_reset: Duration::from_secs(12 * 60 * 60),
            max_second_factor_failures: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lockout {
    #[default]
    Temporary,
    Permanent,
    /// Permanent after the given number of temporary lockouts.
    PermanentAfter(NonZeroU32),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Backoff {
    Linear,
    #[default]
    Multiplicative,
}
