mod conditional;
mod cookie;
mod credential;
mod identity_first;
mod otp;
mod password;
mod unavailable;

use std::sync::Arc;

use kc_model::ProviderId;
use kc_model::vocabulary::authenticator;

pub use self::conditional::UserConfigured;
pub use self::cookie::CookieAuthenticator;
pub use self::credential::CredentialPresence;
pub use self::identity_first::{PasswordForm, UsernameForm};
pub use self::otp::OtpForm;
pub use self::password::UsernamePasswordForm;
pub use self::unavailable::Unavailable;
use crate::provider::{Provider, Registry};

/// The built-in authenticators and conditions under their provider ids.
#[expect(clippy::missing_panics_doc, reason = "built-in provider ids are valid")]
pub fn built_in() -> Registry {
    let id = |raw: &str| ProviderId::parse(raw).expect("built-in provider ids are valid");
    Registry::default()
        .with(
            id(authenticator::COOKIE),
            Provider::Authenticator(Arc::new(CookieAuthenticator)),
        )
        .with(
            id(authenticator::USERNAME_PASSWORD_FORM),
            Provider::Authenticator(Arc::new(UsernamePasswordForm)),
        )
        .with(
            id(authenticator::USERNAME_FORM),
            Provider::Authenticator(Arc::new(UsernameForm)),
        )
        .with(
            id(authenticator::PASSWORD_FORM),
            Provider::Authenticator(Arc::new(PasswordForm)),
        )
        .with(
            id(authenticator::OTP_FORM),
            Provider::Authenticator(Arc::new(OtpForm)),
        )
        .with(
            id(authenticator::CONDITIONAL_USER_CONFIGURED),
            Provider::Condition(Arc::new(UserConfigured)),
        )
        .with(
            id(authenticator::CONDITIONAL_CREDENTIAL),
            Provider::Condition(Arc::new(CredentialPresence)),
        )
        .with(
            id(authenticator::IDENTITY_PROVIDER_REDIRECTOR),
            Provider::Authenticator(Arc::new(Unavailable)),
        )
        .with(
            id(authenticator::ORGANIZATION),
            Provider::Authenticator(Arc::new(Unavailable)),
        )
}
