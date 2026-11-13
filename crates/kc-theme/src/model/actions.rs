use kc_authn::{Message, Page};
use kc_model::{Email, Secret, StringMap};

use super::choices::OrganizationModel;
use super::errors::{ErrorModel, ViolationModel};
use super::fields::FieldModel;
use super::forms::{Extras, WidgetModel, json, qr_svg};
use super::{PageModel, key};

impl<'a> PageModel<'a> {
    /// The model of a page that sets something up, asks a question or reports on the login.
    pub(super) fn of_action(page: &'a Page, messages: &StringMap) -> Self {
        match page {
            Page::RegisterSecurityKey { options, message } => {
                Self::webauthn(false, json(options), *message)
            }
            Page::RegisterPasskey { options, message } => {
                Self::webauthn(true, json(options), *message)
            }
            Page::ConfigureRecoveryCodes { codes, message } => Self::RecoveryCodes {
                codes: codes.iter().map(Secret::expose).collect(),
                message: key(*message),
            },
            Page::UpdatePassword {
                message,
                violations,
            } => Self::UpdatePassword {
                message: key(*message),
                violations: violations.iter().copied().map(ViolationModel::of).collect(),
            },
            Page::ConfigureTotp {
                secret,
                provisioning_uri,
                message,
            } => Self::ConfigureTotp {
                secret: secret.expose(),
                provisioning_uri,
                qr_code: qr_svg(provisioning_uri),
                message: key(*message),
            },
            Page::Consent {
                client,
                scopes,
                message,
            } => Self::Consent {
                client,
                scopes,
                message: key(*message),
            },
            Page::JoinOrganization { organization } => Self::JoinOrganization { organization },
            Page::SelectOrganization { organizations } => Self::SelectOrganization {
                organizations: organizations.iter().map(OrganizationModel::of).collect(),
            },
            Page::EmailSent | Page::Terms | Page::DeleteAccount => Self::Message { message: None },
            Page::DeleteCredential { kind, label } => {
                Self::delete_credential(*kind, label.as_deref(), messages)
            }
            Page::UpdateEmail {
                attributes,
                pending,
                message,
                errors,
            } => Self::UpdateEmail {
                attributes: attributes
                    .iter()
                    .map(|field| FieldModel::of(field, attributes, messages, false))
                    .collect(),
                errors: errors
                    .iter()
                    .map(|error| ErrorModel::of(error, attributes, messages))
                    .collect(),
                pending: pending.as_ref().map(Email::as_str),
                message: key(*message),
            },
            Page::VerifyEmail { address, message } => Self::VerifyEmail {
                address: address.as_str(),
                message: key(*message),
            },
            Page::Register {
                attributes,
                terms,
                human_check,
                errors,
            } => Self::form(
                attributes,
                Extras {
                    terms: *terms,
                    human_check: human_check.as_deref().map(WidgetModel::from),
                },
                errors,
                messages,
            ),
            Page::ReviewProfile { attributes, errors }
            | Page::UpdateProfile { attributes, errors } => {
                Self::form(attributes, Extras::default(), errors, messages)
            }
            Page::HumanCheck { widget, message } => Self::HumanCheck {
                widget: widget.as_ref().into(),
                message: key(*message),
            },
            Page::ConfirmLink {
                provider,
                duplicate,
            } => Self::confirm_link(provider, duplicate, messages),
            Page::ConfirmCertificate { subject, username } => {
                Self::ConfirmCertificate { subject, username }
            }
            Page::LinkEmailSent { provider, address } => Self::LinkEmailSent {
                provider,
                address: address.as_str(),
            },
            _ => Self::Message {
                message: Some(Message::AuthenticationFailed.key()),
            },
        }
    }
}
