use kc_model::AttributeName;
use kc_model::vocabulary::attribute;

use super::super::error::{FieldError, FieldErrorKind};
use super::super::profile::ProfileAttribute;
use super::super::values::{ROOT_ATTRIBUTES, same_values};

use super::building::with_default;
use super::errors::{distinct, errors_or};
use super::{Resolved, Run};

impl Run<'_, '_> {
    pub(super) fn managed(
        &self,
        attribute: &ProfileAttribute<'_>,
    ) -> Result<Resolved, Vec<FieldError>> {
        let name = attribute.name();
        let definition = attribute.definition.as_ref();
        if name == attribute::USERNAME && self.situation.email_is_username() {
            self.username_from_email()
        } else if attribute.access.is_editable() {
            let values = self.submitted(name).unwrap_or_else(|| self.current(name));
            self.checked(attribute, with_default(values, definition))
        } else {
            let current = self.current(name);
            let kept = with_default(current.clone(), definition);
            self.unchanged(name, &[&current, &kept], FieldErrorKind::ReadOnly)
                .map(|()| Resolved::new(name, kept))
        }
    }

    /// The username follows the e-mail address; the old username may still be submitted.
    fn username_from_email(&self) -> Result<Resolved, Vec<FieldError>> {
        let current = self.current(attribute::USERNAME);
        let derived = self
            .attributes
            .iter()
            .find(|attribute| attribute.name() == attribute::EMAIL)
            .and_then(|email| self.managed(email).ok())
            .map(|email| email.values)
            .filter(|values| !values.is_empty())
            .unwrap_or_else(|| current.clone());
        self.unchanged(
            attribute::USERNAME,
            &[&current, &derived],
            FieldErrorKind::ReadOnly,
        )
        .map(|()| Resolved::new(attribute::USERNAME, derived))
    }

    /// An attribute that is not part of the profile here: unmanaged or not selected.
    pub(super) fn other(&self, name: &str) -> Result<Option<Resolved>, Vec<FieldError>> {
        let current = self.current(name);
        let managed = self.config.attribute(name).is_some() || ROOT_ATTRIBUTES.contains(&name);
        let access = (!managed && AttributeName::parse(name).is_ok())
            .then(|| {
                self.situation
                    .unmanaged(self.config.unmanaged_attributes, name)
            })
            .flatten();
        match access {
            Some(access) if access.is_editable() => {
                let values = self.submitted(name).unwrap_or(current);
                errors_or(name, distinct(self.rule_errors(name, &[], &values)))
                    .map(|()| Some(Resolved::new(name, values)))
            }
            Some(_) => self
                .unchanged(name, &[&current], FieldErrorKind::ReadOnly)
                .map(|()| None),
            None => self
                .unchanged(name, &[&current], FieldErrorKind::UnknownAttribute)
                .map(|()| None),
        }
    }

    /// Fails with `kind` when values were submitted that differ from each of `accepted`.
    fn unchanged(
        &self,
        name: &str,
        accepted: &[&[String]],
        kind: FieldErrorKind,
    ) -> Result<(), Vec<FieldError>> {
        self.submitted(name)
            .filter(|submitted| !accepted.iter().any(|values| same_values(submitted, values)))
            .map_or(Ok(()), |_| Err(vec![FieldError::new(name, kind)]))
    }
}
