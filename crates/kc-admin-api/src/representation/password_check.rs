use kc_core::UncheckedRule;
use kc_model::Secret;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::FieldErrorRepresentation;

/// A password to check against the policy.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordCheck {
    pub password: Secret,
}

/// A password to check against the policy for a login no account need have: the rules about
/// the login apply to `username`, those about an account's e-mail address and history do not.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordPolicyCheck {
    pub password: Secret,
    /// The login the password is for; blank names none.
    #[serde(default)]
    pub username: Option<String>,
}

impl PasswordPolicyCheck {
    /// The login the check names, if it names one.
    pub fn login(&self) -> Option<&str> {
        self.username
            .as_deref()
            .map(str::trim)
            .filter(|login| !login.is_empty())
    }
}

/// The rules a checked password breaks, empty when it passes, and the rules left undecided.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PasswordVerdict {
    pub violations: Vec<FieldErrorRepresentation>,
    /// Rules of the policy the check could not decide: about a login or an e-mail address it
    /// does not have, and the history and breaches, which only setting the password checks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unchecked: Vec<UncheckedRuleRepresentation>,
}

/// A rule of the password policy, by Keycloak's id of the policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum UncheckedRuleRepresentation {
    #[serde(rename = "notUsername")]
    NotUsername,
    #[serde(rename = "notEmail")]
    NotEmail,
    #[serde(rename = "passwordHistory")]
    History,
    #[serde(rename = "notBreached")]
    NotBreached,
}

impl From<UncheckedRule> for UncheckedRuleRepresentation {
    fn from(rule: UncheckedRule) -> Self {
        match rule {
            UncheckedRule::NotUsername => Self::NotUsername,
            UncheckedRule::NotEmail => Self::NotEmail,
            UncheckedRule::History => Self::History,
            UncheckedRule::NotBreached => Self::NotBreached,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn rules_are_named_by_keycloak_s_policy_ids() {
        for rule in [
            UncheckedRule::NotUsername,
            UncheckedRule::NotEmail,
            UncheckedRule::History,
            UncheckedRule::NotBreached,
        ] {
            assert_eq!(
                serde_json::to_value(UncheckedRuleRepresentation::from(rule)).unwrap(),
                json!(rule.id())
            );
        }
    }

    #[test]
    fn blank_logins_name_nobody() {
        let check = |username: Option<&str>| PasswordPolicyCheck {
            password: Secret::new("x"),
            username: username.map(str::to_owned),
        };
        assert_eq!(check(Some(" jane ")).login(), Some("jane"));
        assert_eq!(check(Some("  ")).login(), None);
        assert_eq!(check(None).login(), None);
    }
}
