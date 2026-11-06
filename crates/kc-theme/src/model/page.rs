use kc_authn::{CredentialChoice, Message, Page};
use kc_model::StringMap;

use super::choices::{AuthenticatorModel, CredentialModel};
use super::forms::json;
use super::{PageModel, key};

impl<'a> PageModel<'a> {
    /// `messages` name the fields of form pages.
    pub(super) fn otp(
        credentials: &'a [CredentialChoice],
        selected: Option<&kc_model::CredentialId>,
        message: Option<Message>,
    ) -> Self {
        Self::Otp {
            credentials: credentials
                .iter()
                .map(|choice| CredentialModel::of(choice, selected))
                .collect(),
            message: key(message),
        }
    }

    pub(crate) fn of(page: &'a Page, messages: &StringMap) -> Self {
        match page {
            Page::Login {
                username,
                message,
                passkey,
            }
            | Page::Username {
                username,
                message,
                passkey,
            } => Self::Login {
                username: username.as_deref(),
                message: key(*message),
                passkey: passkey.as_ref().map(json),
            },
            Page::ResetCredentials { username, message } => Self::Login {
                username: username.as_deref(),
                message: key(*message),
                passkey: None,
            },
            Page::Password { username, message } => Self::Login {
                username: Some(username),
                message: key(*message),
                passkey: None,
            },
            Page::Otp {
                credentials,
                selected,
                message,
            } => Self::otp(credentials, selected.as_ref(), *message),
            Page::RecoveryCode { message } => Self::Message {
                message: key(*message),
            },
            Page::SecurityKey { options, message } => {
                Self::webauthn(false, json(options), *message)
            }
            Page::Passkey { options, message } => Self::webauthn(true, json(options), *message),
            Page::SelectAuthenticator { options } => Self::SelectAuthenticator {
                options: options.iter().map(AuthenticatorModel::of).collect(),
            },
            Page::Error { message } => Self::Message {
                message: Some(message.key()),
            },
            Page::Component(page) => Self::component(page),
            other => Self::of_action(other, messages),
        }
    }
}
