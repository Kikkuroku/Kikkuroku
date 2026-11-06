use std::borrow::Cow;
use std::iter;

use kc_authn::{FormError, FormField, Message};
use kc_core::PolicyViolation;
use kc_model::{StringMap, Violation};
use serde::Serialize;

use super::fields::label;

#[derive(Debug, Serialize)]
pub(crate) struct ViolationModel {
    key: String,
    value: String,
}

/// A problem with a form field: the message key and its arguments.
#[derive(Debug, Serialize)]
pub(crate) struct ErrorModel<'a> {
    field: &'a str,
    key: Cow<'a, str>,
    args: Vec<String>,
}

impl<'a> ErrorModel<'a> {
    /// Attribute messages receive the attribute's label as `{0}` and their parameters after it.
    pub(super) fn of(error: &'a FormError, fields: &[FormField], messages: &StringMap) -> Self {
        let field = error.field();
        let (key, args) = match error {
            FormError::Attribute(problem) => (
                problem.key(),
                iter::once(label(field, fields, messages))
                    .chain(problem.arguments().into_iter().skip(1))
                    .collect(),
            ),
            FormError::Field { message, .. } => (Cow::Borrowed(message.key()), Vec::new()),
            FormError::Policy { violation, .. } => {
                let ViolationModel { key, value } = ViolationModel::of(*violation);
                (Cow::Owned(key), vec![value])
            }
            _ => (Cow::Borrowed(Message::InvalidRequest.key()), Vec::new()),
        };
        Self { field, key, args }
    }
}

impl ViolationModel {
    pub(super) fn of(violation: PolicyViolation) -> Self {
        Self {
            key: violation.key().into_owned(),
            value: violation.arguments().into_iter().next().unwrap_or_default(),
        }
    }
}
