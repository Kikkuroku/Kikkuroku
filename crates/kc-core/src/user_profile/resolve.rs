use std::collections::BTreeSet;

use kc_model::realm::{AttributeDefinition, UserProfileConfig, Validation};
use kc_model::vocabulary::attribute;
use kc_model::{AttributeName, User, Username};

use super::access::{Access, Situation};
use super::changes::AttributeChanges;
use super::context::{NewUser, ProfileTarget};
use super::error::{FieldError, FieldErrorKind};
use super::profile::ProfileAttribute;
use super::rules::{ValidatorRegistry, ValueRule};
use super::values::{
    ROOT_ATTRIBUTES, apply, current_values, identity_errors, normalize, same_values,
};
use super::vocabulary::limit;

static DEFAULT_LENGTH: Validation = Validation::Length {
    min: None,
    max: Some(limit::DEFAULT_MAX_LENGTH),
};
static EMAIL_FORMAT: Validation = Validation::Email;

/// The values an attribute ends up with.
struct Resolved {
    name: String,
    values: Vec<String>,
}

impl Resolved {
    fn new(name: &str, values: Vec<String>) -> Self {
        Self {
            name: name.to_owned(),
            values,
        }
    }
}

/// One validation of submitted changes.
pub(crate) struct Run<'r, 'a> {
    pub(crate) config: &'r UserProfileConfig,
    pub(crate) validators: &'r ValidatorRegistry,
    pub(crate) situation: Situation<'r>,
    pub(crate) changes: &'r AttributeChanges,
    /// The profile's attributes in this situation.
    pub(crate) attributes: &'r [ProfileAttribute<'a>],
}

impl Run<'_, '_> {
    /// The updated user and the names of the changed attributes, or every field error.
    pub(crate) fn outcome(&self) -> Result<(User, BTreeSet<String>), Vec<FieldError>> {
        let outcomes: Vec<Result<Option<Resolved>, Vec<FieldError>>> = self
            .attributes
            .iter()
            .map(|attribute| self.managed(attribute).map(Some))
            .chain(
                self.changes
                    .names()
                    .filter(|name| {
                        self.attributes
                            .iter()
                            .all(|attribute| attribute.name() != *name)
                    })
                    .map(|name| self.other(name)),
            )
            .collect();
        let errors: Vec<FieldError> = outcomes
            .iter()
            .filter_map(|outcome| outcome.as_ref().err())
            .flatten()
            .cloned()
            .collect();
        if errors.is_empty() {
            self.build(
                outcomes
                    .into_iter()
                    .filter_map(Result::ok)
                    .flatten()
                    .collect(),
            )
            .map_err(|error| vec![error])
        } else {
            Err(errors)
        }
    }

    fn current(&self, name: &str) -> Vec<String> {
        self.situation
            .target
            .existing()
            .map(|user| current_values(user, name))
            .unwrap_or_default()
    }

    fn submitted(&self, name: &str) -> Option<Vec<String>> {
        self.changes.get(name).map(|values| normalize(name, values))
    }

    fn managed(&self, attribute: &ProfileAttribute<'_>) -> Result<Resolved, Vec<FieldError>> {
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
    fn other(&self, name: &str) -> Result<Option<Resolved>, Vec<FieldError>> {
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

    fn checked(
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

    fn rule_errors(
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

    fn build(&self, resolved: Vec<Resolved>) -> Result<(User, BTreeSet<String>), FieldError> {
        let changed: Vec<Resolved> = resolved
            .into_iter()
            .filter(|resolved| !same_values(&resolved.values, &self.current(&resolved.name)))
            .collect();
        let names = changed
            .iter()
            .map(|resolved| resolved.name.clone())
            .collect();
        let keep_email_verified = !self.situation.context.resets_email_verification();
        match self.situation.target {
            ProfileTarget::Existing(user) => Ok(user.clone()),
            ProfileTarget::New(new) => new_user(new, &changed),
        }
        .and_then(|user| {
            changed.into_iter().try_fold(user, |user, resolved| {
                apply(user, &resolved.name, resolved.values, keep_email_verified)
            })
        })
        .map(|user| (user, names))
    }
}

fn new_user(new: NewUser, changed: &[Resolved]) -> Result<User, FieldError> {
    changed
        .iter()
        .find(|resolved| resolved.name == attribute::USERNAME)
        .and_then(|resolved| resolved.values.first())
        .and_then(|value| Username::parse(value).ok())
        .map(|username| User::new(new.id, new.realm, username, new.created_at))
        .ok_or_else(|| FieldError::new(attribute::USERNAME, FieldErrorKind::Required))
}

fn with_default(values: Vec<String>, definition: &AttributeDefinition) -> Vec<String> {
    if values.is_empty() {
        definition.default_value.iter().cloned().collect()
    } else {
        values
    }
}

/// The configured validations, the e-mail format check for e-mail addresses and a length limit
/// for attributes without one.
fn with_built_ins<'v>(
    name: &str,
    validations: &'v [Validation],
) -> impl Iterator<Item = &'v Validation> {
    let email = (name == attribute::EMAIL && !validations.contains(&Validation::Email))
        .then_some(&EMAIL_FORMAT);
    let length = (!validations
        .iter()
        .any(|validation| matches!(validation, Validation::Length { .. })))
    .then_some(&DEFAULT_LENGTH);
    validations.iter().chain(email).chain(length)
}

fn distinct(kinds: impl IntoIterator<Item = FieldErrorKind>) -> Vec<FieldErrorKind> {
    kinds.into_iter().fold(Vec::new(), |seen, kind| {
        if seen.contains(&kind) {
            seen
        } else {
            seen.into_iter().chain([kind]).collect()
        }
    })
}

fn errors_or(name: &str, kinds: Vec<FieldErrorKind>) -> Result<(), Vec<FieldError>> {
    if kinds.is_empty() {
        Ok(())
    } else {
        Err(kinds
            .into_iter()
            .map(|kind| FieldError::new(name, kind))
            .collect())
    }
}
