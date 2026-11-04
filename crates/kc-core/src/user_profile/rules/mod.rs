mod awaited;
mod custom;
mod format;
mod number;
mod text;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use futures::{StreamExt, stream};

use kc_model::realm::Validation;
use kc_model::{ProviderId, RealmContext, Rule, StringMap};

pub use self::awaited::AsyncValidator;
pub(crate) use self::awaited::Check;
use self::awaited::{VerdictRule, Verdicts};
pub use self::custom::CustomValidator;
use self::custom::{CustomRule, UnknownValidatorRule};
use self::format::{EmailRule, LocalDateRule, UriRule};
use self::number::{DoubleRule, IntegerRule};
use self::text::{
    LengthRule, OptionsRule, PatternRule, PersonNameRule, UsernameCharactersRule,
    UsernameScriptRule,
};
use super::error::{CustomViolation, FieldErrorKind};

/// A rule of the user profile: checks one non-blank value of an attribute.
pub trait ValueRule: Rule<str, Broken = FieldErrorKind> {}

impl<R: Rule<str, Broken = FieldErrorKind> + ?Sized> ValueRule for R {}

/// Resolves validations to rules: the built-in ones, registered custom validators, and the
/// verdicts fetched from awaited ones.
#[derive(Clone, Default)]
pub struct ValidatorRegistry {
    custom: BTreeMap<ProviderId, Arc<dyn CustomValidator>>,
    awaited: BTreeMap<ProviderId, Arc<dyn AsyncValidator>>,
    verdicts: Verdicts,
}

impl ValidatorRegistry {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            custom: BTreeMap::new(),
            awaited: BTreeMap::new(),
            verdicts: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn with_awaited(self, provider: ProviderId, validator: Arc<dyn AsyncValidator>) -> Self {
        Self {
            awaited: self
                .awaited
                .into_iter()
                .chain([(provider, validator)])
                .collect(),
            ..self
        }
    }

    /// Whether any validator is awaited, so profiles fetch verdicts before their rules run.
    pub fn awaits_any(&self) -> bool {
        !self.awaited.is_empty()
    }

    /// Whether `provider` is an awaited validator, whose verdicts are fetched before rules run.
    pub(crate) fn awaits(&self, provider: &ProviderId) -> bool {
        !self.custom.contains_key(provider) && self.awaited.contains_key(provider)
    }

    /// This registry with the verdicts of its awaited validators on `checks` of a profile of
    /// `realm` fetched, in turn.
    pub(crate) async fn with_verdicts(&self, realm: RealmContext, checks: BTreeSet<Check>) -> Self {
        let fetched: Vec<(Check, Result<(), CustomViolation>)> = stream::iter(
            checks
                .into_iter()
                .filter(|check| !self.verdicts.contains_key(check)),
        )
        .filter_map(|check| async move {
            let validator = self.awaited.get(&check.provider)?;
            let verdict = validator.check(realm, &check.config, &check.value).await;
            Some((check, verdict))
        })
        .collect()
        .await;
        Self {
            verdicts: self.verdicts.clone().into_iter().chain(fetched).collect(),
            ..self.clone()
        }
    }

    #[must_use]
    pub fn with_custom(self, provider: ProviderId, validator: Arc<dyn CustomValidator>) -> Self {
        Self {
            custom: self
                .custom
                .into_iter()
                .chain([(provider, validator)])
                .collect(),
            ..self
        }
    }

    /// The rule `validation` applies to each value. A custom validator that is not registered
    /// rejects every value.
    pub fn rule<'a>(&'a self, validation: &'a Validation) -> Box<dyn ValueRule + 'a> {
        match validation {
            Validation::Length { min, max } => Box::new(LengthRule::new(*min, *max)),
            Validation::Pattern {
                pattern,
                error_message,
            } => Box::new(PatternRule::new(pattern, error_message.as_deref())),
            Validation::Email => Box::new(EmailRule),
            Validation::Uri => Box::new(UriRule),
            Validation::Integer { min, max } => Box::new(IntegerRule::new(*min, *max)),
            Validation::Double { min, max } => Box::new(DoubleRule::new(*min, *max)),
            Validation::LocalDate => Box::new(LocalDateRule),
            Validation::Options(options) => Box::new(OptionsRule::new(options)),
            Validation::PersonNameProhibitedCharacters => Box::new(PersonNameRule),
            Validation::UsernameProhibitedCharacters => Box::new(UsernameCharactersRule),
            Validation::UsernameNotIdnHomograph => Box::new(UsernameScriptRule),
            Validation::Custom { validator, config } => self.custom_rule(validator, config),
        }
    }

    fn custom_rule<'a>(
        &'a self,
        provider: &'a ProviderId,
        config: &'a StringMap,
    ) -> Box<dyn ValueRule + 'a> {
        match self.custom.get(provider) {
            Some(validator) => Box::new(CustomRule::new(validator.as_ref(), config)),
            None if self.awaited.contains_key(provider) => {
                Box::new(VerdictRule::new(&self.verdicts, provider, config))
            }
            None => Box::new(UnknownValidatorRule::new(provider)),
        }
    }
}

impl fmt::Debug for ValidatorRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatorRegistry")
            .field("custom", &self.custom.keys().collect::<Vec<_>>())
            .field("awaited", &self.awaited.keys().collect::<Vec<_>>())
            .field("verdicts", &self.verdicts.len())
            .finish()
    }
}
