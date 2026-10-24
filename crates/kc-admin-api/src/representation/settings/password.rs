use std::num::NonZeroU32;

use kc_model::realm::{CredentialPolicies, PasswordPolicy};
use kc_model::{Invalid, Realm};
use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::SettingsGroup;
use crate::error::{FieldError, FieldErrors, validated};
use crate::representation::{from_seconds, positive, seconds};
use crate::violation::Refusal;
use crate::vocabulary::{field, settings};

/// `None`: no such rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct PasswordPolicyRepresentation {
    pub min_length: Option<NonZeroU32>,
    pub max_length: Option<NonZeroU32>,
    pub min_digits: Option<NonZeroU32>,
    pub min_lowercase: Option<NonZeroU32>,
    pub min_uppercase: Option<NonZeroU32>,
    pub min_special: Option<NonZeroU32>,
    pub not_username: bool,
    pub not_email: bool,
    /// A regular expression the whole password must match.
    pub pattern: Option<String>,
    /// Previous passwords that may not be reused.
    pub history: Option<NonZeroU32>,
    /// Passwords older than this must be changed at the next login.
    pub expire_after_seconds: Option<u64>,
}

impl From<&PasswordPolicy> for PasswordPolicyRepresentation {
    fn from(policy: &PasswordPolicy) -> Self {
        Self {
            min_length: policy.min_length,
            max_length: policy.max_length,
            min_digits: policy.min_digits,
            min_lowercase: policy.min_lowercase,
            min_uppercase: policy.min_uppercase,
            min_special: policy.min_special,
            not_username: policy.not_username,
            not_email: policy.not_email,
            pattern: policy.pattern.clone(),
            history: policy.history,
            expire_after_seconds: policy.expire_after.map(seconds),
        }
    }
}

impl SettingsGroup for PasswordPolicyRepresentation {
    const SEGMENT: &'static str = settings::PASSWORD_POLICY;

    fn read(realm: &Realm) -> Self {
        Self::from(&realm.credentials.password)
    }

    fn apply(self, realm: Realm) -> Result<Realm, FieldErrors> {
        let lengths = self
            .min_length
            .zip(self.max_length)
            .filter(|(min, max)| max < min)
            .map(|_| FieldError::new(field::MAX_LENGTH, Refusal::BelowMinLength));
        let pattern = self
            .pattern
            .as_deref()
            .and_then(|pattern| Regex::new(pattern).err())
            .map(|err| {
                FieldError::new(
                    field::PATTERN,
                    Invalid::Malformed {
                        reason: err.to_string(),
                    },
                )
            });
        let expiry = self
            .expire_after_seconds
            .and_then(|expiry| positive(field::EXPIRE_AFTER, expiry));
        let password = PasswordPolicy {
            min_length: self.min_length,
            max_length: self.max_length,
            min_digits: self.min_digits,
            min_lowercase: self.min_lowercase,
            min_uppercase: self.min_uppercase,
            min_special: self.min_special,
            not_username: self.not_username,
            not_email: self.not_email,
            pattern: self.pattern,
            history: self.history,
            expire_after: self.expire_after_seconds.map(from_seconds),
        };
        validated(
            Realm {
                credentials: CredentialPolicies {
                    password,
                    ..realm.credentials
                },
                ..realm
            },
            [lengths, pattern, expiry].into_iter().flatten(),
        )
    }
}
