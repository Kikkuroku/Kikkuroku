use std::num::NonZeroU32;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::duration::{hours, minutes, seconds};
use crate::serde_util;

const DEFAULT_FAILURE_FACTOR: NonZeroU32 = NonZeroU32::new(30).unwrap();
const DEFAULT_WAIT_INCREMENT: Duration = minutes(1);
const DEFAULT_MAX_WAIT: Duration = minutes(15);
const DEFAULT_QUICK_LOGIN_CHECK: Duration = seconds(1);
const DEFAULT_MIN_QUICK_LOGIN_WAIT: Duration = minutes(1);
const DEFAULT_FAILURE_RESET: Duration = hours(12);
/// Second-factor failures a new policy tolerates before it locks the user for good.
const DEFAULT_MAX_SECOND_FACTOR_FAILURES: NonZeroU32 = NonZeroU32::new(5).unwrap();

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
            failure_factor: DEFAULT_FAILURE_FACTOR,
            wait_increment: DEFAULT_WAIT_INCREMENT,
            max_wait: DEFAULT_MAX_WAIT,
            quick_login_check: DEFAULT_QUICK_LOGIN_CHECK,
            min_quick_login_wait: DEFAULT_MIN_QUICK_LOGIN_WAIT,
            failure_reset: DEFAULT_FAILURE_RESET,
            max_second_factor_failures: Some(DEFAULT_MAX_SECOND_FACTOR_FAILURES),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_policies_limit_second_factor_failures() {
        assert_eq!(
            BruteForcePolicy::default().max_second_factor_failures,
            NonZeroU32::new(5)
        );
    }
}
