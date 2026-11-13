use std::num::NonZeroU32;

use kc_admin_api::representation::settings::PasswordPolicyRepresentation;

use super::Unsettled;
use crate::vocabulary::realm_setting::{self as setting, policy};

/// Keycloak's password policy as the native one, and the age of a login after which changing
/// the password asks for the password again (`maxAuthAge`).
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Policies {
    pub(crate) password: PasswordPolicyRepresentation,
    pub(crate) max_auth_age: Option<u64>,
}

/// Reads Keycloak's `passwordPolicy`, rules such as `length(12) and notUsername`. The native
/// username and e-mail rules refuse passwords containing them, not only equal to them; a
/// blacklist, whose file is the Keycloak server's, becomes the list of common passwords. Hashing
/// rules are the server's own and left out; rules without a counterpart are refused.
pub(crate) fn policies(raw: &str) -> Result<Policies, Unsettled> {
    raw.split(policy::AND)
        .map(str::trim)
        .filter(|rule| !rule.is_empty())
        .map(Rule::of)
        .try_fold(Policies::default(), |policies, rule| rule.applied(policies))
}

/// One rule: its name, and the value in parentheses after it.
struct Rule<'a> {
    name: &'a str,
    value: Option<&'a str>,
}

impl<'a> Rule<'a> {
    fn of(rule: &'a str) -> Self {
        match rule.split_once(policy::OPEN) {
            Some((name, rest)) => Self {
                name: name.trim(),
                value: Some(rest.strip_suffix(policy::CLOSE).unwrap_or(rest)),
            },
            None => Self {
                name: rule,
                value: None,
            },
        }
    }

    fn applied(self, policies: Policies) -> Result<Policies, Unsettled> {
        let password = policies.password;
        let password = match self.name {
            policy::LENGTH => PasswordPolicyRepresentation {
                min_length: self.count(policy::DEFAULT_LENGTH)?,
                ..password
            },
            policy::MAX_LENGTH => PasswordPolicyRepresentation {
                max_length: self.count(policy::DEFAULT_MAX_LENGTH)?,
                ..password
            },
            policy::DIGITS => PasswordPolicyRepresentation {
                min_digits: self.count(policy::DEFAULT_CHARACTERS)?,
                ..password
            },
            policy::LOWER_CASE => PasswordPolicyRepresentation {
                min_lowercase: self.count(policy::DEFAULT_CHARACTERS)?,
                ..password
            },
            policy::UPPER_CASE => PasswordPolicyRepresentation {
                min_uppercase: self.count(policy::DEFAULT_CHARACTERS)?,
                ..password
            },
            policy::SPECIAL_CHARS => PasswordPolicyRepresentation {
                min_special: self.count(policy::DEFAULT_CHARACTERS)?,
                ..password
            },
            policy::PASSWORD_HISTORY => PasswordPolicyRepresentation {
                history: self.count(policy::DEFAULT_HISTORY)?,
                ..password
            },
            policy::NOT_USERNAME | policy::NOT_CONTAINS_USERNAME => PasswordPolicyRepresentation {
                not_username: true,
                ..password
            },
            policy::NOT_EMAIL => PasswordPolicyRepresentation {
                not_email: true,
                ..password
            },
            policy::PASSWORD_BLACKLIST => PasswordPolicyRepresentation {
                not_common: true,
                ..password
            },
            policy::REGEX_PATTERN => PasswordPolicyRepresentation {
                pattern: Some(self.value.ok_or_else(|| self.invalid())?.to_owned()),
                ..password
            },
            policy::FORCE_EXPIRED_PASSWORD_CHANGE => PasswordPolicyRepresentation {
                expire_after_seconds: Some(
                    self.number(policy::DEFAULT_EXPIRY_DAYS)?
                        .saturating_mul(setting::SECONDS_PER_DAY),
                ),
                ..password
            },
            policy::MAX_AUTH_AGE => {
                return Ok(Policies {
                    password,
                    max_auth_age: Some(self.number(policy::DEFAULT_MAX_AUTH_AGE)?),
                });
            }
            policy::HASH_ALGORITHM
            | policy::HASH_ITERATIONS
            | policy::RECOVERY_CODES_WARNING_THRESHOLD => password,
            _ => {
                return Err(Unsettled::Unsupported {
                    setting: setting::PASSWORD_POLICY,
                    value: self.name.to_owned(),
                });
            }
        };
        Ok(Policies {
            password,
            ..policies
        })
    }

    /// The value, or `default` without one.
    fn number(&self, default: u64) -> Result<u64, Unsettled> {
        self.value.map_or(Ok(default), |value| {
            value.trim().parse().map_err(|_| self.invalid())
        })
    }

    /// The value as a count, none at zero.
    fn count(&self, default: u64) -> Result<Option<NonZeroU32>, Unsettled> {
        let number = self.number(default)?;
        u32::try_from(number)
            .map(NonZeroU32::new)
            .map_err(|_| self.invalid())
    }

    fn invalid(&self) -> Unsettled {
        Unsettled::Invalid {
            setting: setting::PASSWORD_POLICY,
            value: self.name.to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn count(value: u32) -> Option<NonZeroU32> {
        NonZeroU32::new(value)
    }

    #[test]
    fn rules_become_the_native_policy() {
        let read = policies(
            "length(12) and maxLength(100) and digits(2) and lowerCase and upperCase(1) and \
             specialChars(0) and notUsername and notEmail and passwordHistory(5) and \
             forceExpiredPasswordChange(90) and regexPattern(^[a-z0-9]+$) and maxAuthAge(600) and \
             passwordBlacklist(list.txt)",
        )
        .unwrap();
        assert_eq!(
            read,
            Policies {
                password: PasswordPolicyRepresentation {
                    min_length: count(12),
                    max_length: count(100),
                    min_digits: count(2),
                    min_lowercase: count(1),
                    min_uppercase: count(1),
                    min_special: None,
                    not_username: true,
                    not_email: true,
                    not_common: true,
                    context_words: std::collections::BTreeSet::new(),
                    not_breached: false,
                    pattern: Some("^[a-z0-9]+$".to_owned()),
                    history: count(5),
                    expire_after_seconds: Some(90 * 86_400),
                },
                max_auth_age: Some(600),
            }
        );
    }

    #[test]
    fn rules_without_values_take_keycloak_s_defaults() {
        let read = policies("length and passwordHistory and forceExpiredPasswordChange").unwrap();
        assert_eq!(read.password.min_length, count(8));
        assert_eq!(read.password.history, count(3));
        assert_eq!(read.password.expire_after_seconds, Some(365 * 86_400));
    }

    #[test]
    fn containing_the_username_is_the_native_username_rule() {
        let read = policies("notContainsUsername").unwrap();
        assert!(read.password.not_username);
    }

    #[test]
    fn hashing_is_the_server_s_and_blank_policies_are_none() {
        assert_eq!(
            policies("hashAlgorithm(pbkdf2-sha512) and hashIterations(210000)").unwrap(),
            Policies::default()
        );
        assert_eq!(policies("  ").unwrap(), Policies::default());
    }

    #[test]
    fn rules_without_counterpart_and_bad_values_are_refused() {
        for (raw, refused) in [
            ("passwordAge(30)", "passwordAge"),
            ("length(8) and anything", "anything"),
        ] {
            assert_eq!(
                policies(raw),
                Err(Unsettled::Unsupported {
                    setting: setting::PASSWORD_POLICY,
                    value: refused.to_owned()
                }),
                "{raw}"
            );
        }
        for raw in ["length(eight)", "regexPattern", "digits(-1)"] {
            assert!(
                matches!(policies(raw), Err(Unsettled::Invalid { .. })),
                "{raw}"
            );
        }
    }
}
