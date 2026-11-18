//! The user's profile as a headless challenge: what the realm's user profile asks for, and
//! what is wrong with the last answer.

use kc_authn::{FormError, FormField};
use kc_model::Violation;
use kc_model::realm::InputKind;
use serde::Serialize;

/// An attribute to send, by `name`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProfileAttribute {
    pub name: String,
    /// What the attribute is called, when the realm names it; a message key otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub required: bool,
    /// The current value, or the one sent last.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    pub input: InputKind,
    /// The values to choose from, for inputs that offer options.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
}

/// What is wrong with an attribute: a message key and its parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProfileError {
    pub field: String,
    pub message: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<String>,
}

/// The challenge of an update profile page with `fields` and `errors`.
pub(super) fn challenge(fields: &[FormField], errors: &[FormError]) -> super::Challenge {
    super::Challenge::UpdateProfile {
        attributes: attributes(fields),
        errors: self::errors(errors),
    }
}

fn attributes(fields: &[FormField]) -> Vec<ProfileAttribute> {
    fields
        .iter()
        .map(|field| ProfileAttribute {
            name: field.name.clone(),
            label: field.label.clone(),
            required: field.required,
            value: field.value.clone(),
            input: field.input.kind,
            options: field
                .input
                .options
                .iter()
                .map(|option| option.value.clone())
                .collect(),
        })
        .collect()
}

fn errors(errors: &[FormError]) -> Vec<ProfileError> {
    errors
        .iter()
        .filter_map(|error| match error {
            FormError::Attribute(error) => Some(ProfileError {
                field: error.attribute().to_owned(),
                message: error.key().into_owned(),
                parameters: error.arguments(),
            }),
            FormError::Field { field, message } => Some(ProfileError {
                field: (*field).to_owned(),
                message: message.key().to_owned(),
                parameters: Vec::new(),
            }),
            _ => None,
        })
        .collect()
}
