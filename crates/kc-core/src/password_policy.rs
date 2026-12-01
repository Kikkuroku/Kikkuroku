use std::num::NonZeroU32;

use kc_model::realm::PasswordPolicy;
use kc_model::validation::OutOfRange;
use kc_model::{Range, Rule, User};

use crate::common_passwords::is_common;
use crate::password_pattern::password_pattern;
use crate::vocabulary::violation::{key, template};

/// The longest password any policy accepts, in characters: longer ones are refused before any
/// other rule reads them.
pub const MAX_PASSWORD_CHARS: u32 = 1024;

kc_model::violations! {
    keys: key, templates: template;
    /// A rule of the realm's password policy a password breaks, with Keycloak's message key and
    /// the rule's limit as the argument.
    #[derive(Copy, Hash)]
    pub enum PolicyViolation {
        TooShort { min: u32 } = TOO_SHORT,
        TooLong { max: u32 } = TOO_LONG,
        Digits { min: u32 } = DIGITS,
        Lowercase { min: u32 } = LOWERCASE,
        Uppercase { min: u32 } = UPPERCASE,
        Special { min: u32 } = SPECIAL,
        ContainsUsername = USERNAME,
        ContainsEmail = EMAIL,
        /// The password does not match the pattern, or the pattern is invalid.
        Pattern = PATTERN,
        /// The password is the current one or one of the previous `history - 1`.
        Reused { history: u32 } = HISTORY,
        /// The password is the current one, which users choosing a new one may not keep.
        Current = CURRENT,
        Common = COMMON,
        ContextWord = CONTEXT_WORD,
        /// The password appeared in a breach; only setting it checks this.
        Breached = BREACHED,
    }
}

/// Every rule of `policy` that `password` of `user` breaks; empty when it is acceptable.
/// Password history is not checked here.
pub fn password_violations(
    policy: &PasswordPolicy,
    password: &str,
    user: &User,
) -> Vec<PolicyViolation> {
    rule_violations(
        policy,
        password,
        Some(user.username.as_str()),
        user.email.as_ref().map(|email| email.address.as_str()),
    )
}

/// Every rule of `policy` that `password` breaks, comparing it with `login` and `email` where
/// given; the rules about them hold without them.
pub(crate) fn rule_violations(
    policy: &PasswordPolicy,
    password: &str,
    login: Option<&str>,
    email: Option<&str>,
) -> Vec<PolicyViolation> {
    if let Some(too_long) = over_the_hard_limit(policy, password) {
        return vec![too_long];
    }
    let count = |matches: fn(&char) -> bool| {
        u32::try_from(password.chars().filter(matches).count()).unwrap_or(u32::MAX)
    };
    let length = count(|_| true);
    let breaks = |range: Range<u32>, actual: u32| range.check(&actual).err().map(OutOfRange::limit);
    let at_least =
        |rule: Option<NonZeroU32>, actual: u32, violation: fn(u32) -> PolicyViolation| {
            rule.and_then(|min| breaks(Range::at_least(min.get()), actual))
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
            .and_then(|max| breaks(Range::at_most(max.get()), length))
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
        (policy.not_username && login.is_some_and(contains))
            .then_some(PolicyViolation::ContainsUsername),
        (policy.not_email && email.is_some_and(contains)).then_some(PolicyViolation::ContainsEmail),
        (policy.not_common && is_common(password)).then_some(PolicyViolation::Common),
        policy
            .context_words
            .iter()
            .any(|word| contains(word))
            .then_some(PolicyViolation::ContextWord),
        policy
            .pattern
            .as_deref()
            .filter(|pattern| {
                password_pattern(pattern).map_or(true, |regex| !regex.is_match(password))
            })
            .map(|_| PolicyViolation::Pattern),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// The only violation of a password longer than [`MAX_PASSWORD_CHARS`], naming the lower of
/// that limit and the policy's own.
fn over_the_hard_limit(policy: &PasswordPolicy, password: &str) -> Option<PolicyViolation> {
    let hard = usize::try_from(MAX_PASSWORD_CHARS).unwrap_or(usize::MAX);
    password
        .chars()
        .nth(hard)
        .map(|_| PolicyViolation::TooLong {
            max: policy
                .max_length
                .map_or(MAX_PASSWORD_CHARS, |max| max.get().min(MAX_PASSWORD_CHARS)),
        })
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use kc_model::{RealmId, TenantContext, TenantId, UserId, Violation};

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
    fn contradictory_length_bounds_are_both_reported() {
        let policy = PasswordPolicy {
            min_length: n(8),
            max_length: n(4),
            ..PasswordPolicy::default()
        };
        assert_eq!(
            password_violations(&policy, "secret", &jane()),
            [
                PolicyViolation::TooShort { min: 8 },
                PolicyViolation::TooLong { max: 4 },
            ]
        );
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
    fn common_passwords_and_the_organization_s_words_are_refused_in_any_case() {
        let policy = PasswordPolicy {
            not_common: true,
            context_words: ["Acme".to_owned(), "roadrunner".to_owned()].into(),
            ..PasswordPolicy::default()
        };
        assert_eq!(
            password_violations(&policy, "Password1", &jane()),
            [PolicyViolation::Common]
        );
        assert_eq!(
            password_violations(&policy, "acme-Pass9-x", &jane()),
            [PolicyViolation::ContextWord]
        );
        assert_eq!(
            password_violations(&policy, "Beep-ROADRUNNER-beep", &jane()),
            [PolicyViolation::ContextWord]
        );
        assert_eq!(password_violations(&policy, "Str0ng-Pass9", &jane()), []);
        assert_eq!(
            password_violations(&PasswordPolicy::default(), "Password1", &jane()),
            [],
            "without the rules"
        );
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
    fn a_password_over_the_hard_limit_is_only_too_long() {
        let policy = PasswordPolicy {
            min_digits: n(1),
            not_username: true,
            pattern: Some("[0-9]+".to_owned()),
            ..PasswordPolicy::default()
        };
        let limit = usize::try_from(MAX_PASSWORD_CHARS).unwrap();
        assert_eq!(
            password_violations(&policy, &"jane".repeat(limit / 4 + 1), &jane()),
            [PolicyViolation::TooLong {
                max: MAX_PASSWORD_CHARS
            }]
        );
        assert_eq!(
            password_violations(&PasswordPolicy::default(), &"x".repeat(limit), &jane()),
            []
        );
        let tighter = PasswordPolicy {
            max_length: n(64),
            ..policy
        };
        assert_eq!(
            password_violations(&tighter, &"x".repeat(limit + 1), &jane()),
            [PolicyViolation::TooLong { max: 64 }]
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
            PolicyViolation::Common,
            PolicyViolation::ContextWord,
            PolicyViolation::Breached,
        ];
        let keys: std::collections::BTreeSet<String> = limited
            .iter()
            .chain(&plain)
            .map(|violation| violation.key().into_owned())
            .collect();
        assert_eq!(keys.len(), limited.len() + plain.len());
        assert!(
            limited
                .iter()
                .all(|violation| violation.arguments() == ["8"])
        );
        assert!(
            plain
                .iter()
                .all(|violation| violation.arguments().is_empty())
        );
    }
}
