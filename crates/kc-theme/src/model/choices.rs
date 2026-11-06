use kc_authn::{AuthenticatorChoice, CredentialChoice, OrganizationChoice};
use serde::Serialize;

/// A way to authenticate the user may choose.
#[derive(Debug, Serialize)]
pub(crate) struct AuthenticatorModel {
    step: String,
    label: &'static str,
}

impl AuthenticatorModel {
    pub(super) fn of(choice: &AuthenticatorChoice) -> Self {
        Self {
            step: choice.step.to_string(),
            label: choice.label,
        }
    }
}

/// A credential the user may choose.
#[derive(Debug, Serialize)]
pub(crate) struct CredentialModel<'a> {
    id: String,
    label: Option<&'a str>,
    selected: bool,
}

impl<'a> CredentialModel<'a> {
    pub(super) fn of(
        choice: &'a CredentialChoice,
        selected: Option<&kc_model::CredentialId>,
    ) -> Self {
        Self {
            id: choice.id.to_string(),
            label: choice.label.as_deref(),
            selected: selected == Some(&choice.id),
        }
    }
}

/// An organization the user may choose.
#[derive(Debug, Serialize)]
pub(crate) struct OrganizationModel<'a> {
    alias: &'a str,
    name: &'a str,
}

impl<'a> OrganizationModel<'a> {
    pub(super) fn of(choice: &'a OrganizationChoice) -> Self {
        Self {
            alias: &choice.alias,
            name: &choice.name,
        }
    }
}
