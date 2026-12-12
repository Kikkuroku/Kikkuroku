use std::num::NonZeroU32;

use kc_admin_api::representation::settings::{
    BackoffRepresentation, BruteForcePolicyRepresentation, BruteForceRepresentation,
    LockoutRepresentation,
};
use serde::Deserialize;

use super::{Unsettled, non_negative, positive};
use crate::vocabulary::realm_setting::{self as setting, brute_force};

/// Keycloak's brute-force detection.
#[derive(Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct KcBruteForce {
    brute_force_protected: Option<bool>,
    permanent_lockout: Option<bool>,
    max_temporary_lockouts: Option<i64>,
    brute_force_strategy: Option<String>,
    failure_factor: Option<i64>,
    wait_increment_seconds: Option<i64>,
    max_failure_wait_seconds: Option<i64>,
    quick_login_check_milli_seconds: Option<i64>,
    minimum_quick_login_wait_seconds: Option<i64>,
    max_delta_time_seconds: Option<i64>,
    max_secondary_auth_failures: Option<i64>,
}

impl KcBruteForce {
    /// The native group, if the export sets any of it; values it leaves out are the native
    /// defaults.
    pub(crate) fn group(&self) -> Result<Option<BruteForceRepresentation>, Unsettled> {
        if *self == Self::default() {
            return Ok(None);
        }
        if self.brute_force_protected != Some(true) {
            return Ok(Some(BruteForceRepresentation::Disabled));
        }
        let defaults = BruteForcePolicyRepresentation::default();
        let policy = BruteForcePolicyRepresentation {
            lockout: match (self.permanent_lockout, count(self.max_temporary_lockouts)) {
                (Some(true), Some(temporary_lockouts)) => {
                    LockoutRepresentation::PermanentAfter { temporary_lockouts }
                }
                (Some(true), None) => LockoutRepresentation::Permanent,
                _ => LockoutRepresentation::Temporary,
            },
            backoff: self.backoff()?,
            failure_factor: count(self.failure_factor).unwrap_or(defaults.failure_factor),
            wait_increment_seconds: non_negative(self.wait_increment_seconds)
                .unwrap_or(defaults.wait_increment_seconds),
            max_wait_seconds: non_negative(self.max_failure_wait_seconds)
                .unwrap_or(defaults.max_wait_seconds),
            quick_login_check_millis: non_negative(self.quick_login_check_milli_seconds)
                .unwrap_or(defaults.quick_login_check_millis),
            min_quick_login_wait_seconds: non_negative(self.minimum_quick_login_wait_seconds)
                .unwrap_or(defaults.min_quick_login_wait_seconds),
            failure_reset_seconds: non_negative(self.max_delta_time_seconds)
                .unwrap_or(defaults.failure_reset_seconds),
            max_second_factor_failures: count(self.max_secondary_auth_failures),
        };
        Ok(Some(BruteForceRepresentation::Enabled(policy)))
    }

    fn backoff(&self) -> Result<BackoffRepresentation, Unsettled> {
        match self.brute_force_strategy.as_deref() {
            None | Some(brute_force::MULTIPLE) => Ok(BackoffRepresentation::Multiplicative),
            Some(brute_force::LINEAR) => Ok(BackoffRepresentation::Linear),
            Some(other) => Err(Unsettled::Invalid {
                setting: setting::BRUTE_FORCE_STRATEGY,
                value: other.to_owned(),
            }),
        }
    }
}

/// A positive count; none at zero or less.
fn count(value: Option<i64>) -> Option<NonZeroU32> {
    positive(value)
        .and_then(|value| u32::try_from(value).ok())
        .and_then(NonZeroU32::new)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn group(export: Value) -> Result<Option<BruteForceRepresentation>, Unsettled> {
        serde_json::from_value::<KcBruteForce>(export)
            .unwrap()
            .group()
    }

    fn policy(export: Value) -> BruteForcePolicyRepresentation {
        match group(export).unwrap().unwrap() {
            BruteForceRepresentation::Enabled(policy) => policy,
            BruteForceRepresentation::Disabled => BruteForcePolicyRepresentation::default(),
        }
    }

    #[test]
    fn protection_carries_its_limits() {
        let read = policy(json!({
            "bruteForceProtected": true, "bruteForceStrategy": "LINEAR", "failureFactor": 5,
            "waitIncrementSeconds": 30, "maxFailureWaitSeconds": 600,
            "quickLoginCheckMilliSeconds": 500, "minimumQuickLoginWaitSeconds": 10,
            "maxDeltaTimeSeconds": 3600, "maxSecondaryAuthFailures": 3,
        }));
        assert_eq!(read.backoff, BackoffRepresentation::Linear);
        assert_eq!(read.lockout, LockoutRepresentation::Temporary);
        assert_eq!(read.failure_factor.get(), 5);
        assert_eq!(
            (read.wait_increment_seconds, read.max_wait_seconds),
            (30, 600)
        );
        assert_eq!(
            (
                read.quick_login_check_millis,
                read.min_quick_login_wait_seconds
            ),
            (500, 10)
        );
        assert_eq!(read.failure_reset_seconds, 3600);
        assert_eq!(read.max_second_factor_failures, NonZeroU32::new(3));
    }

    #[test]
    fn permanent_lockouts_may_follow_temporary_ones() {
        let lockout = |export: Value| policy(export).lockout;
        assert_eq!(
            lockout(json!({"bruteForceProtected": true, "permanentLockout": true})),
            LockoutRepresentation::Permanent
        );
        assert_eq!(
            lockout(
                json!({"bruteForceProtected": true, "permanentLockout": true,
                           "maxTemporaryLockouts": 2})
            ),
            LockoutRepresentation::PermanentAfter {
                temporary_lockouts: NonZeroU32::new(2).unwrap()
            }
        );
    }

    #[test]
    fn unprotected_realms_and_unknown_strategies() {
        assert_eq!(
            group(json!({"bruteForceProtected": false, "failureFactor": 5})),
            Ok(Some(BruteForceRepresentation::Disabled))
        );
        assert_eq!(group(json!({})), Ok(None));
        assert_eq!(
            group(json!({"bruteForceProtected": true, "bruteForceStrategy": "RANDOM"})),
            Err(Unsettled::Invalid {
                setting: setting::BRUTE_FORCE_STRATEGY,
                value: "RANDOM".to_owned()
            })
        );
        let defaults = policy(json!({"bruteForceProtected": true, "failureFactor": 0}));
        assert_eq!(
            defaults,
            BruteForcePolicyRepresentation {
                max_second_factor_failures: None,
                ..BruteForcePolicyRepresentation::default()
            },
            "a realm that did not count second-factor failures is imported as it was"
        );
    }
}
