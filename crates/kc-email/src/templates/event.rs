use kc_model::StringMap;

use super::fill::fill;
use crate::error::{EmailError, EmailErrorKind, EmailResult};
use crate::vocabulary::event_message as key;

const MISSING_MESSAGE: &str = "no message ";

/// An event on a user's account they are told of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventNotice {
    LoginError,
    UpdatePassword,
    UpdateTotp,
    RemoveTotp,
    /// A credential of the type `credential` was set up or changed.
    UpdateCredential {
        credential: String,
    },
    RemoveCredential {
        credential: String,
    },
    TemporaryLockout,
    PermanentLockout,
}

/// The subject and body telling of an event, filled in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct EventText {
    pub(super) subject: String,
    pub(super) body: String,
}

impl EventNotice {
    /// The keys of the subject and the body.
    const fn keys(&self) -> (&'static str, &'static str) {
        match self {
            Self::LoginError => (key::LOGIN_ERROR_SUBJECT, key::LOGIN_ERROR_BODY),
            Self::UpdatePassword => (key::UPDATE_PASSWORD_SUBJECT, key::UPDATE_PASSWORD_BODY),
            Self::UpdateTotp => (key::UPDATE_TOTP_SUBJECT, key::UPDATE_TOTP_BODY),
            Self::RemoveTotp => (key::REMOVE_TOTP_SUBJECT, key::REMOVE_TOTP_BODY),
            Self::UpdateCredential { .. } => {
                (key::UPDATE_CREDENTIAL_SUBJECT, key::UPDATE_CREDENTIAL_BODY)
            }
            Self::RemoveCredential { .. } => {
                (key::REMOVE_CREDENTIAL_SUBJECT, key::REMOVE_CREDENTIAL_BODY)
            }
            Self::TemporaryLockout => (key::TEMPORARY_LOCKOUT_SUBJECT, key::TEMPORARY_LOCKOUT_BODY),
            Self::PermanentLockout => (key::PERMANENT_LOCKOUT_SUBJECT, key::PERMANENT_LOCKOUT_BODY),
        }
    }

    /// The body's arguments in Keycloak's order: the credential type first where there is one,
    /// then the time and, except for lockouts, the address.
    fn args(&self, at: &str, from: &str) -> Vec<String> {
        match self {
            Self::UpdateCredential { credential } | Self::RemoveCredential { credential } => {
                vec![credential.clone(), at.to_owned(), from.to_owned()]
            }
            Self::TemporaryLockout | Self::PermanentLockout => vec![at.to_owned()],
            Self::LoginError | Self::UpdatePassword | Self::UpdateTotp | Self::RemoveTotp => {
                vec![at.to_owned(), from.to_owned()]
            }
        }
    }

    /// The text telling of the event at `at` from the address `from`, with `messages`.
    pub(super) fn text(
        &self,
        at: &str,
        from: Option<&str>,
        messages: &StringMap,
    ) -> EmailResult<EventText> {
        let message = |name: &str| {
            messages.get(name).cloned().ok_or_else(|| {
                EmailError::new(EmailErrorKind::Template, [MISSING_MESSAGE, name].concat())
            })
        };
        let from =
            from.map_or_else(|| message(key::UNKNOWN_ADDRESS), |from| Ok(from.to_owned()))?;
        let (subject, body) = self.keys();
        Ok(EventText {
            subject: message(subject)?,
            body: fill(&message(body)?, &self.args(at, &from)),
        })
    }
}
