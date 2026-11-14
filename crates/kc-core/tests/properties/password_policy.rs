use std::collections::BTreeSet;
use std::num::NonZeroU32;

use chrono::DateTime;
use kc_core::{PolicyViolation, password_violations};
use kc_model::realm::PasswordPolicy;
use kc_model::{RealmId, TenantContext, TenantId, User, UserId};
use proptest::prelude::*;
use proptest::{collection, option};

const PASSWORD: &str = "[a-zA-Z0-9!-/ ]{0,16}|jane[a-z]{0,3}|.{0,12}";

fn bound() -> impl Strategy<Value = Option<NonZeroU32>> {
    option::of((1_u32..20).prop_map(|n| NonZeroU32::new(n).unwrap()))
}

fn policy() -> impl Strategy<Value = PasswordPolicy> {
    (
        (bound(), bound(), bound(), bound(), bound(), bound()),
        any::<bool>(),
        any::<bool>(),
        (any::<bool>(), collection::btree_set("[a-z]{3,5}", 0..3)),
        option::of(prop_oneof![
            Just(".*".to_owned()),
            Just("[a-z]+".to_owned()),
            Just("(".to_owned()),
            any::<String>(),
        ]),
    )
        .prop_map(|(bounds, not_username, not_email, (not_common, context_words), pattern)| {
            let (min_length, max_length, min_digits, min_lowercase, min_uppercase, min_special) =
                bounds;
            PasswordPolicy {
                min_length,
                max_length,
                min_digits,
                min_lowercase,
                min_uppercase,
                min_special,
                not_username,
                not_email,
                not_common,
                context_words,
                pattern,
                ..PasswordPolicy::default()
            }
        })
}

fn jane() -> User {
    User::new(
        UserId::generate(),
        TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
        "jane".parse().unwrap(),
        DateTime::UNIX_EPOCH,
    )
    .with_email("jane.doe@example.com".parse().unwrap(), true)
}

fn violations(policy: &PasswordPolicy, password: &str) -> BTreeSet<String> {
    password_violations(policy, password, &jane())
        .iter()
        .map(|violation| format!("{violation:?}"))
        .collect()
}

/// `policy` with every rule of `extra` added.
fn tightened(policy: &PasswordPolicy, extra: &PasswordPolicy) -> PasswordPolicy {
    PasswordPolicy {
        min_length: policy.min_length.or(extra.min_length),
        max_length: policy.max_length.or(extra.max_length),
        min_digits: policy.min_digits.or(extra.min_digits),
        min_lowercase: policy.min_lowercase.or(extra.min_lowercase),
        min_uppercase: policy.min_uppercase.or(extra.min_uppercase),
        min_special: policy.min_special.or(extra.min_special),
        not_username: policy.not_username || extra.not_username,
        not_email: policy.not_email || extra.not_email,
        not_common: policy.not_common || extra.not_common,
        context_words: policy
            .context_words
            .union(&extra.context_words)
            .cloned()
            .collect(),
        pattern: policy.pattern.clone().or_else(|| extra.pattern.clone()),
        ..policy.clone()
    }
}

proptest! {
    #[test]
    fn no_rules_no_violations(password in PASSWORD) {
        prop_assert!(password_violations(&PasswordPolicy::default(), &password, &jane()).is_empty());
    }

    #[test]
    fn violations_report_the_configured_bounds(policy in policy(), password in PASSWORD) {
        let length = u32::try_from(password.chars().count()).unwrap();
        let get = |bound: Option<NonZeroU32>| bound.map(NonZeroU32::get);
        for violation in password_violations(&policy, &password, &jane()) {
            match violation {
                PolicyViolation::TooShort { min } => {
                    prop_assert_eq!(Some(min), get(policy.min_length));
                    prop_assert!(length < min);
                }
                PolicyViolation::TooLong { max } => {
                    prop_assert_eq!(Some(max), get(policy.max_length));
                    prop_assert!(length > max);
                }
                PolicyViolation::Digits { min } => prop_assert_eq!(Some(min), get(policy.min_digits)),
                PolicyViolation::Lowercase { min } => prop_assert_eq!(Some(min), get(policy.min_lowercase)),
                PolicyViolation::Uppercase { min } => prop_assert_eq!(Some(min), get(policy.min_uppercase)),
                PolicyViolation::Special { min } => prop_assert_eq!(Some(min), get(policy.min_special)),
                PolicyViolation::ContainsUsername => prop_assert!(policy.not_username),
                PolicyViolation::ContainsEmail => prop_assert!(policy.not_email),
                PolicyViolation::Common => prop_assert!(policy.not_common),
                PolicyViolation::ContextWord => prop_assert!(!policy.context_words.is_empty()),
                PolicyViolation::Reused { .. } | PolicyViolation::Current | PolicyViolation::Breached => {
                    prop_assert!(false, "checked by change_password only");
                }
                PolicyViolation::Pattern => prop_assert!(policy.pattern.is_some()),
            }
        }
    }

    #[test]
    fn more_rules_never_remove_violations(policy in policy(), extra in policy(), password in PASSWORD) {
        let tighter = tightened(&policy, &extra);
        prop_assert!(violations(&policy, &password).is_subset(&violations(&tighter, &password)));
    }

    #[test]
    fn identities_are_found_in_any_case(prefix in "[0-9]{0,3}", suffix in "[!-/]{0,3}", upper in any::<bool>()) {
        let policy = PasswordPolicy { not_username: true, not_email: true, ..PasswordPolicy::default() };
        let embed = |identity: &str| {
            let identity = if upper { identity.to_ascii_uppercase() } else { identity.to_owned() };
            format!("{prefix}{identity}{suffix}")
        };
        prop_assert_eq!(
            password_violations(&policy, &embed("jane"), &jane()),
            [PolicyViolation::ContainsUsername]
        );
        prop_assert_eq!(
            password_violations(&policy, &embed("jane.doe@example.com"), &jane()),
            [PolicyViolation::ContainsUsername, PolicyViolation::ContainsEmail]
        );
    }

    #[test]
    fn violations_are_reported_once_in_rule_order(policy in policy(), password in PASSWORD) {
        let reported = password_violations(&policy, &password, &jane());
        let rank = |violation: &PolicyViolation| match violation {
            PolicyViolation::TooShort { .. } => 0,
            PolicyViolation::TooLong { .. } => 1,
            PolicyViolation::Digits { .. } => 2,
            PolicyViolation::Lowercase { .. } => 3,
            PolicyViolation::Uppercase { .. } => 4,
            PolicyViolation::Special { .. } => 5,
            PolicyViolation::ContainsUsername => 6,
            PolicyViolation::ContainsEmail => 7,
            PolicyViolation::Common => 8,
            PolicyViolation::ContextWord => 9,
            PolicyViolation::Pattern => 10,
            PolicyViolation::Reused { .. } | PolicyViolation::Current => 11,
            PolicyViolation::Breached => 12,
        };
        prop_assert!(reported.windows(2).all(|pair| rank(&pair[0]) < rank(&pair[1])));
    }
}
