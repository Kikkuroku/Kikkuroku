use std::num::NonZeroU32;
use std::time::Duration;

use kc_model::Realm;
use kc_model::realm::{Backoff, BruteForcePolicy, BruteForceProtection, Lockout};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::SettingsGroup;
use crate::error::FieldErrors;
use crate::representation::{from_seconds, seconds};
use crate::vocabulary::settings;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "protection",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum BruteForceRepresentation {
    #[default]
    Disabled,
    Enabled(BruteForcePolicyRepresentation),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct BruteForcePolicyRepresentation {
    pub lockout: LockoutRepresentation,
    pub backoff: BackoffRepresentation,
    /// Failures before the account is locked.
    pub failure_factor: NonZeroU32,
    pub wait_increment_seconds: u64,
    pub max_wait_seconds: u64,
    /// Two failures closer than this count as a quick login ...
    pub quick_login_check_millis: u64,
    /// ... which locks the account for at least this long.
    pub min_quick_login_wait_seconds: u64,
    /// The failure count resets after this long without failures.
    pub failure_reset_seconds: u64,
    /// Second-factor failures tolerated before lockout; `None`: not counted.
    pub max_second_factor_failures: Option<NonZeroU32>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "mode",
    rename_all = "snake_case",
    deny_unknown_fields,
    rename_all_fields = "camelCase"
)]
pub enum LockoutRepresentation {
    #[default]
    Temporary,
    Permanent,
    /// Permanent after this many temporary lockouts.
    PermanentAfter {
        temporary_lockouts: NonZeroU32,
    },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BackoffRepresentation {
    Linear,
    #[default]
    Multiplicative,
}

impl Default for BruteForcePolicyRepresentation {
    fn default() -> Self {
        Self::from(&BruteForcePolicy::default())
    }
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

impl From<&BruteForcePolicy> for BruteForcePolicyRepresentation {
    fn from(policy: &BruteForcePolicy) -> Self {
        Self {
            lockout: match policy.lockout {
                Lockout::Temporary => LockoutRepresentation::Temporary,
                Lockout::Permanent => LockoutRepresentation::Permanent,
                Lockout::PermanentAfter(temporary_lockouts) => {
                    LockoutRepresentation::PermanentAfter { temporary_lockouts }
                }
            },
            backoff: match policy.backoff {
                Backoff::Linear => BackoffRepresentation::Linear,
                Backoff::Multiplicative => BackoffRepresentation::Multiplicative,
            },
            failure_factor: policy.failure_factor,
            wait_increment_seconds: seconds(policy.wait_increment),
            max_wait_seconds: seconds(policy.max_wait),
            quick_login_check_millis: millis(policy.quick_login_check),
            min_quick_login_wait_seconds: seconds(policy.min_quick_login_wait),
            failure_reset_seconds: seconds(policy.failure_reset),
            max_second_factor_failures: policy.max_second_factor_failures,
        }
    }
}

impl From<BruteForcePolicyRepresentation> for BruteForcePolicy {
    fn from(policy: BruteForcePolicyRepresentation) -> Self {
        Self {
            lockout: match policy.lockout {
                LockoutRepresentation::Temporary => Lockout::Temporary,
                LockoutRepresentation::Permanent => Lockout::Permanent,
                LockoutRepresentation::PermanentAfter { temporary_lockouts } => {
                    Lockout::PermanentAfter(temporary_lockouts)
                }
            },
            backoff: match policy.backoff {
                BackoffRepresentation::Linear => Backoff::Linear,
                BackoffRepresentation::Multiplicative => Backoff::Multiplicative,
            },
            failure_factor: policy.failure_factor,
            wait_increment: from_seconds(policy.wait_increment_seconds),
            max_wait: from_seconds(policy.max_wait_seconds),
            quick_login_check: Duration::from_millis(policy.quick_login_check_millis),
            min_quick_login_wait: from_seconds(policy.min_quick_login_wait_seconds),
            failure_reset: from_seconds(policy.failure_reset_seconds),
            max_second_factor_failures: policy.max_second_factor_failures,
        }
    }
}

impl SettingsGroup for BruteForceRepresentation {
    const SEGMENT: &'static str = settings::BRUTE_FORCE;

    fn read(realm: &Realm) -> Self {
        match &realm.brute_force {
            BruteForceProtection::Disabled => Self::Disabled,
            BruteForceProtection::Enabled(policy) => Self::Enabled(policy.into()),
        }
    }

    fn apply(self, realm: Realm) -> Result<Realm, FieldErrors> {
        Ok(Realm {
            brute_force: match self {
                Self::Disabled => BruteForceProtection::Disabled,
                Self::Enabled(policy) => BruteForceProtection::Enabled(policy.into()),
            },
            ..realm
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tag_selects_the_policy_and_unknown_members_are_rejected() {
        let enabled: BruteForceRepresentation =
            serde_json::from_str(r#"{"protection": "enabled", "failureFactor": 5}"#).unwrap();
        let BruteForceRepresentation::Enabled(policy) = &enabled else {
            panic!("expected an enabled policy");
        };
        assert_eq!(policy.failure_factor.get(), 5);
        assert_eq!(policy.backoff, BackoffRepresentation::Multiplicative);
        let json = serde_json::to_value(&enabled).unwrap();
        assert_eq!(json["protection"], "enabled");
        assert_eq!(
            serde_json::from_value::<BruteForceRepresentation>(json).unwrap(),
            enabled
        );
        assert!(
            serde_json::from_str::<BruteForceRepresentation>(
                r#"{"protection": "enabled", "failureFactr": 5}"#
            )
            .is_err()
        );
    }
}
