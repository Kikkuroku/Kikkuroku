//! Checking a candidate password before it is set: against an account, against a login no
//! account has yet, or against the password alone.

use kc_model::User;
use kc_model::realm::PasswordPolicy;

use crate::password_policy::{PolicyViolation, rule_violations};
use crate::vocabulary::password_rule;

/// Who a candidate password is for, which decides what the rules comparing it with a login or an
/// e-mail address see.
#[derive(Debug, Clone, Copy)]
pub enum PasswordSubject<'a> {
    /// An account: its username and e-mail address.
    Account(&'a User),
    /// A login no account has yet, as a registration form asks about it.
    Login(&'a str),
    /// Nobody in particular: only the rules about the password itself apply.
    Nobody,
}

/// A rule of the realm's policy a check leaves undecided.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UncheckedRule {
    /// Not the username: the check names no login.
    NotUsername,
    /// Not the e-mail address: the subject has none.
    NotEmail,
    /// Not a recent password: hashing the candidate against the stored ones would tell whether it
    /// is one of them, so only setting the password checks this.
    History,
    /// Not breached: only setting the password asks the source.
    NotBreached,
}

impl UncheckedRule {
    /// The rule's id, as Keycloak names its password policies.
    pub const fn id(self) -> &'static str {
        match self {
            Self::NotUsername => password_rule::NOT_USERNAME,
            Self::NotEmail => password_rule::NOT_EMAIL,
            Self::History => password_rule::HISTORY,
            Self::NotBreached => password_rule::NOT_BREACHED,
        }
    }
}

/// What the realm's policy makes of a candidate password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordVerdict {
    /// Every rule the password breaks; empty when it passes the rules checked.
    pub violations: Vec<PolicyViolation>,
    pub unchecked: Vec<UncheckedRule>,
}

/// Checks `password` against `policy` for `subject` without setting it.
pub fn check_password(
    policy: &PasswordPolicy,
    password: &str,
    subject: PasswordSubject<'_>,
) -> PasswordVerdict {
    let (login, email) = match subject {
        PasswordSubject::Account(user) => (
            Some(user.username.as_str()),
            user.email.as_ref().map(|email| email.address.as_str()),
        ),
        PasswordSubject::Login(login) => (Some(login), None),
        PasswordSubject::Nobody => (None, None),
    };
    let unchecked = [
        (policy.not_username && login.is_none()).then_some(UncheckedRule::NotUsername),
        (policy.not_email && email.is_none()).then_some(UncheckedRule::NotEmail),
        policy.history.map(|_| UncheckedRule::History),
        policy.not_breached.then_some(UncheckedRule::NotBreached),
    ];
    PasswordVerdict {
        violations: rule_violations(policy, password, login, email),
        unchecked: unchecked.into_iter().flatten().collect(),
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use chrono::Utc;
    use kc_model::{RealmId, TenantContext, TenantId, UserId};

    use super::*;

    fn policy() -> PasswordPolicy {
        PasswordPolicy {
            min_length: NonZeroU32::new(8),
            not_username: true,
            not_email: true,
            history: NonZeroU32::new(3),
            ..PasswordPolicy::default()
        }
    }

    fn jane(email: Option<&str>) -> User {
        let user = User::new(
            UserId::generate(),
            TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
            "jane".parse().unwrap(),
            Utc::now(),
        );
        match email {
            Some(email) => user.with_email(email.parse().unwrap(), true),
            None => user,
        }
    }

    #[test]
    fn accounts_are_checked_against_their_login_and_address() {
        let user = jane(Some("ada@example.com"));
        let verdict = check_password(
            &policy(),
            "Ada@Example.com1",
            PasswordSubject::Account(&user),
        );
        assert_eq!(verdict.violations, [PolicyViolation::ContainsEmail]);
        assert_eq!(verdict.unchecked, [UncheckedRule::History]);

        let verdict = check_password(&policy(), "my-jane-pass", PasswordSubject::Account(&user));
        assert_eq!(verdict.violations, [PolicyViolation::ContainsUsername]);
    }

    #[test]
    fn an_account_without_an_address_leaves_that_rule_unchecked() {
        let user = jane(None);
        let verdict = check_password(&policy(), "long enough", PasswordSubject::Account(&user));
        assert_eq!(verdict.violations, []);
        assert_eq!(
            verdict.unchecked,
            [UncheckedRule::NotEmail, UncheckedRule::History]
        );
    }

    #[test]
    fn logins_without_accounts_are_checked_against_the_login_alone() {
        let verdict = check_password(&policy(), "x-JOHN-x", PasswordSubject::Login("john"));
        assert_eq!(verdict.violations, [PolicyViolation::ContainsUsername]);
        assert_eq!(
            verdict.unchecked,
            [UncheckedRule::NotEmail, UncheckedRule::History]
        );
    }

    #[test]
    fn nobody_leaves_every_rule_about_the_subject_unchecked() {
        let verdict = check_password(&policy(), "short", PasswordSubject::Nobody);
        assert_eq!(verdict.violations, [PolicyViolation::TooShort { min: 8 }]);
        assert_eq!(
            verdict.unchecked,
            [
                UncheckedRule::NotUsername,
                UncheckedRule::NotEmail,
                UncheckedRule::History
            ]
        );
        assert_eq!(
            verdict
                .unchecked
                .iter()
                .map(|rule| rule.id())
                .collect::<Vec<_>>(),
            ["notUsername", "notEmail", "passwordHistory"]
        );
    }

    #[test]
    fn rules_the_policy_does_not_have_are_never_unchecked() {
        let verdict = check_password(&PasswordPolicy::default(), "x", PasswordSubject::Nobody);
        assert_eq!(verdict.violations, []);
        assert_eq!(verdict.unchecked, []);
    }
}
