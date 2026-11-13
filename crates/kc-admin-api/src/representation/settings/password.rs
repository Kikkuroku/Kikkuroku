use std::collections::BTreeSet;
use std::num::NonZeroU32;

use kc_model::realm::{CredentialPolicies, PasswordPolicy};
use kc_model::validation::{Refused, Validated, validated};
use kc_model::{FieldPath, Invalid, Range, Realm, Rule};
use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::SettingsGroup;
use crate::representation::{from_seconds, positive, seconds};
use crate::violation::Refusal;
use crate::vocabulary::{field, settings};

const CONTEXT_WORD_MIN: usize = 3;
const CONTEXT_WORD_MAX: usize = 64;
const CONTEXT_WORDS_MAX: usize = 500;

/// `None`: no such rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each switch is a rule of its own, turned on or off independently"
)]
pub struct PasswordPolicyRepresentation {
    pub min_length: Option<NonZeroU32>,
    pub max_length: Option<NonZeroU32>,
    pub min_digits: Option<NonZeroU32>,
    pub min_lowercase: Option<NonZeroU32>,
    pub min_uppercase: Option<NonZeroU32>,
    pub min_special: Option<NonZeroU32>,
    pub not_username: bool,
    pub not_email: bool,
    /// Not one of about 97 000 of the most common passwords, whatever the case.
    pub not_common: bool,
    /// Words of the organization (its names, products, places) no password may contain,
    /// whatever the case: 3 to 64 characters each, at most 500.
    pub context_words: BTreeSet<String>,
    /// Not a password that appeared in known breaches, as the server's source tells
    /// (`breached_passwords` in the server's configuration).
    pub not_breached: bool,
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
            not_common: policy.not_common,
            context_words: policy.context_words.clone(),
            not_breached: policy.not_breached,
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

    fn apply(self, realm: Realm) -> Validated<Realm> {
        let lengths = self
            .min_length
            .zip(self.max_length)
            .filter(|(min, max)| max < min)
            .map(|_| Refused::new(field::MAX_LENGTH, Refusal::BelowMinLength));
        let pattern = self
            .pattern
            .as_deref()
            .and_then(|pattern| Regex::new(pattern).err())
            .map(|err| {
                Refused::new(
                    field::PATTERN,
                    Invalid::Malformed {
                        reason: err.to_string(),
                    },
                )
            });
        let expiry = self
            .expire_after_seconds
            .and_then(|expiry| positive(field::EXPIRE_AFTER, expiry));
        let words = context_words(&self.context_words);
        let password = PasswordPolicy {
            min_length: self.min_length,
            max_length: self.max_length,
            min_digits: self.min_digits,
            min_lowercase: self.min_lowercase,
            min_uppercase: self.min_uppercase,
            min_special: self.min_special,
            not_username: self.not_username,
            not_email: self.not_email,
            not_common: self.not_common,
            context_words: self.context_words,
            not_breached: self.not_breached,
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
            [lengths, pattern, expiry]
                .into_iter()
                .flatten()
                .chain(words),
        )
    }
}

/// Refusals of context words that are too short, too long or too many: a short word would
/// refuse most passwords.
fn context_words(words: &BTreeSet<String>) -> Vec<Refused> {
    let length = Range::between(CONTEXT_WORD_MIN, CONTEXT_WORD_MAX);
    let lengths = words.iter().filter_map(|word| {
        length
            .check(&word.trim().chars().count())
            .err()
            .map(|broken| {
                Refused::new(
                    FieldPath::member(field::CONTEXT_WORDS).at(word.as_str()),
                    Invalid::length(broken),
                )
            })
    });
    let count = (words.len() > CONTEXT_WORDS_MAX).then(|| {
        Refused::new(
            field::CONTEXT_WORDS,
            Invalid::TooMany {
                max: CONTEXT_WORDS_MAX,
            },
        )
    });
    lengths.chain(count).collect()
}
