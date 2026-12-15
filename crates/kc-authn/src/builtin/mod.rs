mod access;
mod adoption;
mod attribute;
mod client_scope;
mod code_attempts;
mod conditional;
mod cookie;
mod credential;
mod failures;
mod human;
mod identity_first;
mod identity_provider;
mod invited;
mod level;
mod lookup;
mod organization;
mod otp;
mod password;
mod password_check;
mod recovery_code;
mod refusal;
mod registration;
mod reset;
mod role;
mod session_limits;
mod stored_password;
mod sub_flow;
mod unavailable;
mod webauthn;
mod x509;

use std::sync::Arc;

use kc_model::ProviderId;
use kc_model::vocabulary::authenticator;

pub use self::access::{AllowAccess, DenyAccess};
pub use self::adoption::adopted;
pub use self::attribute::{OrganizationAttribute, UserAttribute};
pub use self::client_scope::ClientScopeRequested;
pub use self::code_attempts::{MAX_WRONG_CODES, WRONG_CODE_WINDOW};
pub(crate) use self::code_attempts::{out_of_codes, wrong_code};
pub use self::conditional::UserConfigured;
pub use self::cookie::CookieAuthenticator;
pub use self::credential::CredentialPresence;
pub(crate) use self::failures::{attempts, locked, record, succeeded};
pub use self::human::with_human_checks;
pub use self::identity_first::{PasswordForm, UsernameForm};
pub use self::identity_provider::IdentityProviderRedirector;
pub use self::level::LevelOfAuthentication;
pub(crate) use self::lookup::find_user;
pub use self::organization::OrganizationIdentityFirst;
pub use self::otp::OtpForm;
pub use self::password::UsernamePasswordForm;
pub(crate) use self::password_check::verify_password;
pub use self::recovery_code::RecoveryCodeForm;
pub(crate) use self::refusal::Refusal;
pub use self::registration::{
    RegistrationPage, RegistrationPassword, RegistrationTerms, RegistrationUserCreation,
    registered_user_id,
};
pub use self::reset::{ResetCredentialEmail, ResetCredentialsChooseUser, ResetOtp, ResetPassword};
pub use self::role::UserRole;
pub use self::session_limits::UserSessionLimits;
pub(crate) use self::stored_password::password_credential;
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
pub fn built_in_with(verifier: &Verifier) -> Registry {
    let id = |raw: &'static str| ProviderId::from_builtin(raw);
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
