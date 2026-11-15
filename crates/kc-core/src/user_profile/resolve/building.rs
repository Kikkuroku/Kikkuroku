use std::collections::BTreeSet;

use kc_model::realm::{AttributeDefinition, Validation};
use kc_model::vocabulary::attribute;
use kc_model::{User, Username};

use super::super::context::{NewUser, ProfileTarget};
use super::super::error::{FieldError, FieldErrorKind};
use super::super::values::{apply, same_values};
use super::super::vocabulary::limit;

use super::{Resolved, Run};

static DEFAULT_LENGTH: Validation = Validation::Length {
    min: None,
    max: Some(limit::DEFAULT_MAX_LENGTH),
};
static EMAIL_FORMAT: Validation = Validation::Email;

fn new_user(new: NewUser, changed: &[Resolved]) -> Result<User, FieldError> {
    changed
        .iter()
        .find(|resolved| resolved.name == attribute::USERNAME)
        .and_then(|resolved| resolved.values.first())
        .and_then(|value| Username::parse(value).ok())
        .map(|username| User::new(new.id, new.realm, username, new.created_at))
        .ok_or_else(|| FieldError::new(attribute::USERNAME, FieldErrorKind::Required))
}

pub(super) fn with_default(values: Vec<String>, definition: &AttributeDefinition) -> Vec<String> {
    if values.is_empty() {
        definition.default_value.iter().cloned().collect()
    } else {
        values
    }
}

/// The configured validations, the e-mail format check for e-mail addresses and a length limit
/// for attributes without one.
pub(super) fn with_built_ins<'v>(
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

impl Run<'_, '_> {
    pub(super) fn build(
        &self,
        resolved: Vec<Resolved>,
    ) -> Result<(User, BTreeSet<String>), FieldError> {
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
