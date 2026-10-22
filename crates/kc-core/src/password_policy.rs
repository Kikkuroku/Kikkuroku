use std::num::NonZeroU32;

use kc_model::User;
use kc_model::realm::PasswordPolicy;
use regex::Regex;

use crate::vocabulary::violation;

/// A rule of the realm's password policy a password breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PolicyViolation {
    TooShort {
        min: u32,
    },
    TooLong {
        max: u32,
    },
    Digits {
        min: u32,
    },
    Lowercase {
        min: u32,
    },
    Uppercase {
        min: u32,
    },
    Special {
        min: u32,
    },
    ContainsUsername,
    ContainsEmail,
    /// The password does not match the pattern, or the pattern is invalid.
    Pattern,
    /// The password is the current one or one of the previous `history - 1`.
    Reused {
        history: u32,
    },
}

impl PolicyViolation {
    /// The message key of the broken rule.
    pub const fn message_key(self) -> &'static str {
        match self {
            Self::TooShort { .. } => violation::TOO_SHORT,
            Self::TooLong { .. } => violation::TOO_LONG,
            Self::Digits { .. } => violation::DIGITS,
            Self::Lowercase { .. } => violation::LOWERCASE,
            Self::Uppercase { .. } => violation::UPPERCASE,
            Self::Special { .. } => violation::SPECIAL,
            Self::ContainsUsername => violation::USERNAME,
            Self::ContainsEmail => violation::EMAIL,
            Self::Pattern => violation::PATTERN,
            Self::Reused { .. } => violation::HISTORY,
        }
    }

    /// The parameters of the message: the rule's limit, if it has one.
    pub fn parameters(self) -> Vec<String> {
        match self {
            Self::TooShort { min }
            | Self::Digits { min }
            | Self::Lowercase { min }
            | Self::Uppercase { min }
            | Self::Special { min } => vec![min.to_string()],
            Self::TooLong { max } => vec![max.to_string()],
            Self::Reused { history } => vec![history.to_string()],
            Self::ContainsUsername | Self::ContainsEmail | Self::Pattern => Vec::new(),
        }
    }
}

/// Every rule of `policy` that `password` of `user` breaks; empty when it is acceptable.
/// Password history is not checked here.
pub fn password_violations(
    policy: &PasswordPolicy,
    password: &str,
    user: &User,
) -> Vec<PolicyViolation> {
    let count = |matches: fn(&char) -> bool| {
        u32::try_from(password.chars().filter(matches).count()).unwrap_or(u32::MAX)
    };
    let length = count(|_| true);
    let at_least =
        |rule: Option<NonZeroU32>, actual: u32, violation: fn(u32) -> PolicyViolation| {
            rule.map(NonZeroU32::get)
                .filter(|min| actual < *min)
                .map(violation)
        };
    let lowered = password.to_lowercase();
    let contains = |value: &str| !value.is_empty() && lowered.contains(&value.to_lowercase());
    [
        at_least(policy.min_length, length, |min| PolicyViolation::TooShort {
            min,
        }),
        policy
            .max_length
            .map(NonZeroU32::get)
            .filter(|max| length > *max)
            .map(|max| PolicyViolation::TooLong { max }),
        at_least(policy.min_digits, count(char::is_ascii_digit), |min| {
            PolicyViolation::Digits { min }
        }),
        at_least(policy.min_lowercase, count(|c| c.is_lowercase()), |min| {
            PolicyViolation::Lowercase { min }
        }),
        at_least(policy.min_uppercase, count(|c| c.is_uppercase()), |min| {
            PolicyViolation::Uppercase { min }
        }),
        at_least(
            policy.min_special,
            count(|c| !c.is_alphanumeric() && !c.is_whitespace()),
            |min| PolicyViolation::Special { min },
        ),
        (policy.not_username && contains(user.username.as_str()))
            .then_some(PolicyViolation::ContainsUsername),
        (policy.not_email
            && user
                .email
                .as_ref()
                .is_some_and(|email| contains(email.address.as_str())))
        .then_some(PolicyViolation::ContainsEmail),
        policy
            .pattern
            .as_deref()
            .filter(|pattern| {
                Regex::new(&anchored(pattern)).map_or(true, |regex| !regex.is_match(password))
            })
            .map(|_| PolicyViolation::Pattern),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// The whole password has to match, as in Keycloak.
fn anchored(pattern: &str) -> String {
    const START: &str = "^(?:";
    const END: &str = ")$";
    [START, pattern, END].concat()
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use kc_model::{RealmId, TenantContext, TenantId, UserId};

    use super::*;

    fn jane() -> User {
        User::new(
            UserId::generate(),
            TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
            "jane".parse().unwrap(),
            Utc::now(),
        )
        .with_email("jane@example.com".parse().unwrap(), true)
    }

    fn n(value: u32) -> Option<NonZeroU32> {
        NonZeroU32::new(value)
    }

    #[test]
    fn every_broken_rule_is_reported() {
        let policy = PasswordPolicy {
            min_length: n(10),
            min_digits: n(2),
            min_uppercase: n(1),
            min_special: n(1),
            not_username: true,
            ..PasswordPolicy::default()
        };
        assert_eq!(
            password_violations(&policy, "myjane1", &jane()),
            [
                PolicyViolation::TooShort { min: 10 },
                PolicyViolation::Digits { min: 2 },
                PolicyViolation::Uppercase { min: 1 },
                PolicyViolation::Special { min: 1 },
                PolicyViolation::ContainsUsername,
            ]
        );
        assert_eq!(password_violations(&policy, "Str0ng-Pass9", &jane()), []);
    }

    #[test]
    fn patterns_match_the_whole_password() {
        let policy = PasswordPolicy {
            pattern: Some("[a-z]+".to_owned()),
            ..PasswordPolicy::default()
        };
        assert_eq!(password_violations(&policy, "abc", &jane()), []);
        assert_eq!(
            password_violations(&policy, "abc1", &jane()),
            [PolicyViolation::Pattern]
        );
        let invalid = PasswordPolicy {
            pattern: Some("(".to_owned()),
            ..PasswordPolicy::default()
        };
        assert_eq!(
            password_violations(&invalid, "abc", &jane()),
            [PolicyViolation::Pattern]
        );
    }

    #[test]
    fn every_violation_names_its_message_and_limit() {
        let limited = [
            PolicyViolation::TooShort { min: 8 },
            PolicyViolation::TooLong { max: 8 },
            PolicyViolation::Digits { min: 8 },
            PolicyViolation::Lowercase { min: 8 },
            PolicyViolation::Uppercase { min: 8 },
            PolicyViolation::Special { min: 8 },
        ];
        let plain = [
            PolicyViolation::ContainsUsername,
            PolicyViolation::ContainsEmail,
            PolicyViolation::Pattern,
        ];
        let keys: std::collections::BTreeSet<&str> = limited
            .iter()
            .chain(&plain)
            .map(|violation| violation.message_key())
            .collect();
        assert_eq!(keys.len(), limited.len() + plain.len());
        assert!(
            limited
                .iter()
                .all(|violation| violation.parameters() == ["8"])
        );
        assert!(
            plain
                .iter()
                .all(|violation| violation.parameters().is_empty())
        );
    }
}
