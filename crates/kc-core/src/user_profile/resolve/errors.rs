use kc_model::realm::Validation;

use super::super::access::Access;
use super::super::error::{FieldError, FieldErrorKind};
use super::super::profile::ProfileAttribute;
use super::super::rules::ValueRule;
use super::super::values::identity_errors;
use super::super::vocabulary::limit;

use super::building::with_built_ins;
use super::{Resolved, Run};

pub(super) fn distinct(kinds: impl IntoIterator<Item = FieldErrorKind>) -> Vec<FieldErrorKind> {
    kinds.into_iter().fold(Vec::new(), |seen, kind| {
        if seen.contains(&kind) {
            seen
        } else {
            seen.into_iter().chain([kind]).collect()
        }
    })
}

pub(super) fn errors_or(name: &str, kinds: Vec<FieldErrorKind>) -> Result<(), Vec<FieldError>> {
    if kinds.is_empty() {
        Ok(())
    } else {
        Err(kinds
            .into_iter()
            .map(|kind| FieldError::new(name, kind))
            .collect())
    }
}

impl Run<'_, '_> {
    pub(super) fn checked(
        &self,
        attribute: &ProfileAttribute<'_>,
        values: Vec<String>,
    ) -> Result<Resolved, Vec<FieldError>> {
        let name = attribute.name();
        errors_or(name, self.value_errors(attribute, &values)).map(|()| Resolved::new(name, values))
    }

    fn value_errors(
        &self,
        attribute: &ProfileAttribute<'_>,
        values: &[String],
    ) -> Vec<FieldErrorKind> {
        let required = attribute.access == Access::Required;
        let definition = attribute.definition.as_ref();
        if values.is_empty() {
            required
                .then_some(FieldErrorKind::Required)
                .into_iter()
                .collect()
        } else {
            let count = (!definition.multivalued && values.len() > limit::SINGLE_VALUE).then_some(
                FieldErrorKind::ValueCount {
                    min: usize::from(required),
                    max: limit::SINGLE_VALUE,
                },
            );
            let errors = distinct(count.into_iter().chain(self.rule_errors(
                attribute.name(),
                &definition.validations,
                values,
            )));
            if errors.is_empty() {
                identity_errors(attribute.name(), values)
            } else {
                errors
            }
        }
    }

    pub(super) fn rule_errors(
        &self,
        name: &str,
        validations: &[Validation],
        values: &[String],
    ) -> Vec<FieldErrorKind> {
        let rules: Vec<Box<dyn ValueRule + '_>> = with_built_ins(name, validations)
            .map(|validation| self.validators.rule(validation))
            .collect();
        values
            .iter()
            .flat_map(|value| rules.iter().filter_map(|rule| rule.check(value).err()))
            .collect()
    }
}
