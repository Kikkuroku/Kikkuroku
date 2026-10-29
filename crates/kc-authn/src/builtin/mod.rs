mod access;
mod attribute;
mod client_scope;
mod conditional;
mod cookie;
mod credential;
mod human;
mod identity_first;
mod identity_provider;
mod level;
mod organization;
mod otp;
mod password;
mod recovery_code;
mod registration;
mod reset;
mod role;
mod session_limits;
mod sub_flow;
mod unavailable;
mod webauthn;
mod x509;

use std::sync::Arc;

use kc_model::ProviderId;
use kc_model::vocabulary::authenticator;

pub use self::access::{AllowAccess, DenyAccess};
pub use self::attribute::{OrganizationAttribute, UserAttribute};
pub use self::client_scope::ClientScopeRequested;
pub use self::conditional::UserConfigured;
pub use self::cookie::CookieAuthenticator;
pub use self::credential::CredentialPresence;
pub use self::human::with_human_checks;
pub use self::identity_first::{PasswordForm, UsernameForm};
pub use self::identity_provider::IdentityProviderRedirector;
pub use self::level::LevelOfAuthentication;
pub use self::organization::OrganizationIdentityFirst;
pub use self::otp::OtpForm;
pub use self::password::UsernamePasswordForm;
pub use self::recovery_code::RecoveryCodeForm;
pub use self::registration::{
    RegistrationPage, RegistrationPassword, RegistrationTerms, RegistrationUserCreation,
};
pub use self::reset::{ResetCredentialEmail, ResetCredentialsChooseUser, ResetOtp, ResetPassword};
pub use self::role::UserRole;
pub use self::session_limits::UserSessionLimits;
pub use self::sub_flow::SubFlowExecuted;
pub use self::unavailable::Unavailable;
pub use self::webauthn::{PasskeyForm, SecurityKeyForm};
pub use self::x509::X509Username;
use crate::provider::{Provider, Registry};
use crate::webauthn::{Verifier, native_verifier};

/// The built-in authenticators and conditions under their provider ids, verifying WebAuthn
/// with the built-in verifier.
pub fn built_in() -> Registry {
    built_in_with(&native_verifier())
}

/// The built-in authenticators and conditions, verifying WebAuthn with `verifier`.
#[expect(clippy::missing_panics_doc, reason = "built-in provider ids are valid")]
pub fn built_in_with(verifier: &Verifier) -> Registry {
    let id = |raw: &str| ProviderId::parse(raw).expect("built-in provider ids are valid");
    [
        login_steps(verifier),
        conditions(),
        registration_and_reset(),
    ]
    .into_iter()
    .flatten()
    .fold(Registry::default(), |registry, (name, provider)| {
        registry.with(id(name), provider)
    })
}

/// Authenticators of browser logins.
fn login_steps(verifier: &Verifier) -> Vec<(&'static str, Provider)> {
    vec![
        (
            authenticator::COOKIE,
            Provider::Authenticator(Arc::new(CookieAuthenticator)),
        ),
        (
            authenticator::X509_USERNAME,
            Provider::Authenticator(Arc::new(X509Username)),
        ),
        (
            authenticator::USERNAME_PASSWORD_FORM,
            Provider::Authenticator(Arc::new(UsernamePasswordForm::new(verifier.clone()))),
        ),
        (
            authenticator::USERNAME_FORM,
            Provider::Authenticator(Arc::new(UsernameForm::new(verifier.clone()))),
        ),
        (
            authenticator::PASSWORD_FORM,
            Provider::Authenticator(Arc::new(PasswordForm)),
        ),
        (
            authenticator::OTP_FORM,
            Provider::Authenticator(Arc::new(OtpForm)),
        ),
        (
            authenticator::WEBAUTHN,
            Provider::Authenticator(Arc::new(SecurityKeyForm::new(verifier.clone()))),
        ),
        (
            authenticator::WEBAUTHN_PASSWORDLESS,
            Provider::Authenticator(Arc::new(PasskeyForm::new(verifier.clone()))),
        ),
        (
            authenticator::RECOVERY_CODE_FORM,
            Provider::Authenticator(Arc::new(RecoveryCodeForm)),
        ),
        (
            authenticator::ALLOW_ACCESS,
            Provider::Authenticator(Arc::new(AllowAccess)),
        ),
        (
            authenticator::DENY_ACCESS,
            Provider::Authenticator(Arc::new(DenyAccess)),
        ),
        (
            authenticator::USER_SESSION_LIMITS,
            Provider::Authenticator(Arc::new(UserSessionLimits)),
        ),
        (
            authenticator::IDENTITY_PROVIDER_REDIRECTOR,
            Provider::Authenticator(Arc::new(IdentityProviderRedirector)),
        ),
        (
            authenticator::ORGANIZATION,
            Provider::Authenticator(Arc::new(OrganizationIdentityFirst)),
        ),
    ]
}

/// Conditions of conditional sub-flows.
fn conditions() -> Vec<(&'static str, Provider)> {
    vec![
        (
            authenticator::CONDITIONAL_USER_CONFIGURED,
            Provider::Condition(Arc::new(UserConfigured)),
        ),
        (
            authenticator::CONDITIONAL_CREDENTIAL,
            Provider::Condition(Arc::new(CredentialPresence)),
        ),
        (
            authenticator::CONDITIONAL_USER_ROLE,
            Provider::Condition(Arc::new(UserRole)),
        ),
        (
            authenticator::CONDITIONAL_USER_ATTRIBUTE,
            Provider::Condition(Arc::new(UserAttribute)),
        ),
        (
            authenticator::CONDITIONAL_ORGANIZATION_ATTRIBUTE,
            Provider::Condition(Arc::new(OrganizationAttribute)),
        ),
        (
            authenticator::CONDITIONAL_CLIENT_SCOPE,
            Provider::Condition(Arc::new(ClientScopeRequested)),
        ),
        (
            authenticator::CONDITIONAL_SUB_FLOW_EXECUTED,
            Provider::Condition(Arc::new(SubFlowExecuted)),
        ),
        (
            authenticator::CONDITIONAL_LEVEL_OF_AUTHENTICATION,
            Provider::Condition(Arc::new(LevelOfAuthentication)),
        ),
    ]
}

/// The steps of the registration and reset-credentials flows.
fn registration_and_reset() -> Vec<(&'static str, Provider)> {
    vec![
        (
            authenticator::REGISTRATION_PAGE_FORM,
            Provider::Form(Arc::new(RegistrationPage)),
        ),
        (
            authenticator::REGISTRATION_USER_CREATION,
            Provider::FormAction(Arc::new(RegistrationUserCreation)),
        ),
        (
            authenticator::REGISTRATION_PASSWORD,
            Provider::FormAction(Arc::new(RegistrationPassword)),
        ),
        (
            authenticator::REGISTRATION_TERMS_AND_CONDITIONS,
            Provider::FormAction(Arc::new(RegistrationTerms)),
        ),
        (
            authenticator::RESET_CREDENTIALS_CHOOSE_USER,
            Provider::Authenticator(Arc::new(ResetCredentialsChooseUser)),
        ),
        (
            authenticator::RESET_CREDENTIAL_EMAIL,
            Provider::Authenticator(Arc::new(ResetCredentialEmail)),
        ),
        (
            authenticator::RESET_PASSWORD,
            Provider::Authenticator(Arc::new(ResetPassword)),
        ),
        (
            authenticator::RESET_OTP,
            Provider::Authenticator(Arc::new(ResetOtp)),
        ),
    ]
}
