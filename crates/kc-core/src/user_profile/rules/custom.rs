use kc_model::{ProviderId, Rule, StringMap};

use crate::user_profile::error::{CustomViolation, FieldErrorKind};

/// A validator for `Validation::Custom`, registered under its provider id.
pub trait CustomValidator: Send + Sync {
    /// Checks one non-blank value against the validator configuration of the attribute.
    fn check(&self, config: &StringMap, value: &str) -> Result<(), CustomViolation>;
}

pub(super) struct CustomRule<'a> {
    validator: &'a dyn CustomValidator,
    config: &'a StringMap,
}

impl<'a> CustomRule<'a> {
    pub(super) fn new(validator: &'a dyn CustomValidator, config: &'a StringMap) -> Self {
        Self { validator, config }
    }
}

impl Rule<str> for CustomRule<'_> {
    type Broken = FieldErrorKind;

    fn check(&self, value: &str) -> Result<(), FieldErrorKind> {
        self.validator
            .check(self.config, value)
            .map_err(FieldErrorKind::Custom)
    }
}

pub(super) struct UnknownValidatorRule<'a> {
    provider: &'a ProviderId,
}

impl<'a> UnknownValidatorRule<'a> {
    pub(super) const fn new(provider: &'a ProviderId) -> Self {
        Self { provider }
    }
}

impl Rule<str> for UnknownValidatorRule<'_> {
    type Broken = FieldErrorKind;

    fn check(&self, _value: &str) -> Result<(), FieldErrorKind> {
        Err(FieldErrorKind::UnknownValidator(self.provider.clone()))
    }
}
