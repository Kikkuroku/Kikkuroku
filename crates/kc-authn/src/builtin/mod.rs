mod access;
mod attribute;
mod client_scope;
mod conditional;
mod cookie;
mod credential;
mod identity_first;
mod identity_provider;
mod otp;
mod password;
mod registration;
mod reset;
mod role;
mod sub_flow;
mod unavailable;

use std::sync::Arc;

use kc_model::ProviderId;
use kc_model::vocabulary::authenticator;

pub use self::access::{AllowAccess, DenyAccess};
pub use self::attribute::UserAttribute;
pub use self::client_scope::ClientScopeRequested;
pub use self::conditional::UserConfigured;
pub use self::cookie::CookieAuthenticator;
pub use self::credential::CredentialPresence;
pub use self::identity_first::{PasswordForm, UsernameForm};
pub use self::identity_provider::IdentityProviderRedirector;
pub use self::otp::OtpForm;
pub use self::password::UsernamePasswordForm;
pub use self::registration::{RegistrationPage, RegistrationPassword, RegistrationUserCreation};
pub use self::reset::{ResetCredentialEmail, ResetCredentialsChooseUser, ResetOtp, ResetPassword};
pub use self::role::UserRole;
pub use self::sub_flow::SubFlowExecuted;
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
            id(authenticator::CONDITIONAL_USER_ROLE),
            Provider::Condition(Arc::new(UserRole)),
        )
        .with(
            id(authenticator::CONDITIONAL_USER_ATTRIBUTE),
            Provider::Condition(Arc::new(UserAttribute)),
        )
        .with(
            id(authenticator::CONDITIONAL_CLIENT_SCOPE),
            Provider::Condition(Arc::new(ClientScopeRequested)),
        )
        .with(
            id(authenticator::CONDITIONAL_SUB_FLOW_EXECUTED),
            Provider::Condition(Arc::new(SubFlowExecuted)),
        )
        .with(
            id(authenticator::ALLOW_ACCESS),
            Provider::Authenticator(Arc::new(AllowAccess)),
        )
        .with(
            id(authenticator::DENY_ACCESS),
            Provider::Authenticator(Arc::new(DenyAccess)),
        )
        .with(
            id(authenticator::IDENTITY_PROVIDER_REDIRECTOR),
            Provider::Authenticator(Arc::new(IdentityProviderRedirector)),
        )
        .with(
            id(authenticator::ORGANIZATION),
            Provider::Authenticator(Arc::new(Unavailable)),
        )
        .with(
            id(authenticator::REGISTRATION_PAGE_FORM),
            Provider::Form(Arc::new(RegistrationPage)),
        )
        .with(
            id(authenticator::REGISTRATION_USER_CREATION),
            Provider::FormAction(Arc::new(RegistrationUserCreation)),
        )
        .with(
            id(authenticator::REGISTRATION_PASSWORD),
            Provider::FormAction(Arc::new(RegistrationPassword)),
        )
        .with(
            id(authenticator::RESET_CREDENTIALS_CHOOSE_USER),
            Provider::Authenticator(Arc::new(ResetCredentialsChooseUser)),
        )
        .with(
            id(authenticator::RESET_CREDENTIAL_EMAIL),
            Provider::Authenticator(Arc::new(ResetCredentialEmail)),
        )
        .with(
            id(authenticator::RESET_PASSWORD),
            Provider::Authenticator(Arc::new(ResetPassword)),
        )
        .with(
            id(authenticator::RESET_OTP),
            Provider::Authenticator(Arc::new(ResetOtp)),
        )
}
