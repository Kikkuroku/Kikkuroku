use kc_authn::{Failure, Message, Page};

use crate::vocabulary::event_error;

/// The event error for a page that rejected the user's answer.
pub(super) fn rejection(page: &Page) -> Option<&'static str> {
    match page {
        Page::Login {
            message: Some(Message::InvalidCredentials),
            ..
        }
        | Page::Otp {
            message: Some(Message::InvalidOtp),
            ..
        }
        | Page::RecoveryCode {
            message: Some(Message::InvalidRecoveryCode),
        }
        | Page::Login {
            message: Some(Message::InvalidWebAuthn),
            ..
        }
        | Page::Username {
            message: Some(Message::InvalidWebAuthn),
            ..
        }
        | Page::SecurityKey {
            message: Some(Message::InvalidWebAuthn),
            ..
        }
        | Page::Passkey {
            message: Some(Message::InvalidWebAuthn),
            ..
        } => Some(event_error::INVALID_CREDENTIALS),
        Page::Login {
            message: Some(Message::AccountDisabled),
            ..
        }
        | Page::Username {
            message: Some(Message::AccountDisabled),
            ..
        }
        | Page::Passkey {
            message: Some(Message::AccountDisabled),
            ..
        } => Some(event_error::USER_DISABLED),
        _ => None,
    }
}

pub(crate) fn failure_code(failure: &Failure) -> &'static str {
    match failure {
        Failure::UnknownUser => event_error::UNKNOWN_USER,
        Failure::CredentialSetupRequired => event_error::CREDENTIAL_SETUP_REQUIRED,
        Failure::UserDisabled => event_error::USER_DISABLED,
        Failure::UserLocked => event_error::USER_LOCKED,
        Failure::AccessDenied(_) => event_error::ACCESS_DENIED,
        _ => event_error::NOT_AUTHENTICATED,
    }
}
