mod custom;
mod format;
mod number;
mod text;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use kc_model::realm::Validation;
use kc_model::{ProviderId, Rule, StringMap};

pub use self::custom::CustomValidator;
use self::custom::{CustomRule, UnknownValidatorRule};
use self::format::{EmailRule, LocalDateRule, UriRule};
use self::number::{DoubleRule, IntegerRule};
use self::text::{
    LengthRule, OptionsRule, PatternRule, PersonNameRule, UsernameCharactersRule,
    UsernameScriptRule,
};
use super::error::FieldErrorKind;

/// A rule of the user profile: checks one non-blank value of an attribute.
pub trait ValueRule: Rule<str, Broken = FieldErrorKind> {}

impl<R: Rule<str, Broken = FieldErrorKind> + ?Sized> ValueRule for R {}

/// Resolves validations to rules: the built-in ones and registered custom validators.
#[derive(Clone, Default)]
pub struct ValidatorRegistry {
    custom: BTreeMap<ProviderId, Arc<dyn CustomValidator>>,
}

impl ValidatorRegistry {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            custom: BTreeMap::new(),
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
        self.custom.get(provider).map_or_else(
            || Box::new(UnknownValidatorRule::new(provider)) as Box<dyn ValueRule>,
            |validator| Box::new(CustomRule::new(validator.as_ref(), config)),
        )
    }
}

impl fmt::Debug for ValidatorRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatorRegistry")
            .field("custom", &self.custom.keys().collect::<Vec<_>>())
            .finish()
    }
}
