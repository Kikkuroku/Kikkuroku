use kc_core::{FieldError, PolicyViolation};
use kc_model::{Alias, Email, MessageKey, Secret, User};

use crate::notification::Notification;

/// What a step reports back to the flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Succeeded; `Some` identifies the user.
    Success(Option<User>),
    /// The user gave `username`, which names `user` (`None`: nobody). Succeeds either way, so
    /// that unknown names look like known ones; later steps reject users who are nobody.
    Identified {
        username: String,
        user: Option<User>,
    },
    /// Show the page and wait for the user's answer.
    Challenge(Page),
    /// Like [`Outcome::Challenge`], and send `notification` once the request's transaction
    /// committed.
    Notify {
        page: Page,
        notification: Notification,
    },
    /// Succeeded; the user completes the required action before the login finishes.
    Require(Alias),
    /// Send the browser elsewhere and wait for it to come back.
    Redirect(Redirect),
    /// Failed in a way the user cannot fix in this flow.
    Failure(Failure),
    /// Did not apply; the flow goes on without it.
    Attempted,
}

/// Where a step sends the browser instead of showing a page.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Redirect {
    /// To sign in at the identity provider with this alias.
    IdentityProvider(Alias),
}

/// Why a flow cannot complete.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Failure {
    /// No step identified a user.
    UnknownUser,
    /// A required credential is missing and cannot be set up.
    CredentialSetupRequired,
    UserDisabled,
    UserLocked,
    /// No combination of steps succeeded.
    NotAuthenticated,
    /// A step denied access; `Some` names the message to show instead of the default.
    AccessDenied(Option<MessageKey>),
}

impl Failure {
    /// The key of the text to show.
    pub fn message_key(&self) -> &str {
        match self {
            Self::AccessDenied(Some(key)) => key.as_str(),
            _ => Message::from(self.clone()).key(),
        }
    }
}

/// A page shown to the user, rendered by the server's theme.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Page {
    Login {
        username: Option<String>,
        message: Option<Message>,
    },
    /// Asks who is signing in.
    Username {
        username: Option<String>,
        message: Option<Message>,
    },
    /// Asks for the password of `username`, the name given earlier.
    Password {
        username: String,
        message: Option<Message>,
    },
    Otp {
        message: Option<Message>,
    },
    UpdatePassword {
        message: Option<Message>,
        violations: Vec<PolicyViolation>,
    },
    ConfigureTotp {
        secret: Secret,
        provisioning_uri: String,
        message: Option<Message>,
    },
    /// Asks the user to let `client` access `scopes` (their consent texts).
    Consent {
        client: String,
        scopes: Vec<String>,
    },
    /// Asks the user to accept the realm's terms and conditions.
    Terms,
    /// The registration form: the profile attributes a new user fills in, the password fields,
    /// and what is wrong with the last submission.
    Register {
        attributes: Vec<FormField>,
        errors: Vec<FormError>,
    },
    /// Asks for the username or e-mail address of the account whose credentials to reset.
    ResetCredentials {
        username: Option<String>,
        message: Option<Message>,
    },
    /// Tells the user that an e-mail with further instructions is on its way.
    EmailSent,
    /// Asks the user to open the link sent to `address`; answering the page asks for another
    /// e-mail.
    VerifyEmail {
        address: Email,
        message: Option<Message>,
    },
    Error {
        message: Message,
    },
}

/// An input of a form page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormField {
    /// The form field's name, e.g. a user profile attribute.
    pub name: String,
    /// What the field is called; themes fall back to a text for `name`.
    pub label: Option<String>,
    pub required: bool,
    /// What the user submitted last.
    pub value: Option<String>,
}

/// What is wrong with a field of a submitted form.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FormError {
    /// A user profile attribute, as the user profile reports it.
    Attribute(FieldError),
    /// `field` needs the user's attention, e.g. because it is missing.
    Field {
        field: &'static str,
        message: Message,
    },
    /// The password in `field` breaks a rule of the realm's password policy.
    Policy {
        field: &'static str,
        violation: PolicyViolation,
    },
}

impl FormError {
    /// The name of the field at fault.
    pub fn field(&self) -> &str {
        match self {
            Self::Attribute(error) => error.attribute(),
            Self::Field { field, .. } | Self::Policy { field, .. } => field,
        }
    }
}

/// A message on a page; themes look up its text by [`Message::key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Message {
    InvalidCredentials,
    AccountDisabled,
    AccountTemporarilyLocked,
    InvalidOtp,
    MissingUsername,
    MissingPassword,
    PasswordMismatch,
    PasswordPolicy,
    SessionExpired,
    AuthenticationFailed,
    InvalidRequest,
    AccessDenied,
    /// An e-mail with further instructions is on its way.
    EmailSent,
    /// Another e-mail was asked for too soon after the last one.
    ResendTooSoon,
    EmailVerified,
    AccountUpdated,
    /// An e-mail link expired, was used already or is not valid.
    ExpiredLink,
    /// Signing in through an identity provider failed.
    IdentityProviderFailed,
}

impl Message {
    pub const fn key(self) -> &'static str {
        use crate::vocabulary::message;
        match self {
            Self::InvalidCredentials => message::INVALID_CREDENTIALS,
            Self::AccountDisabled => message::ACCOUNT_DISABLED,
            Self::AccountTemporarilyLocked => message::ACCOUNT_TEMPORARILY_LOCKED,
            Self::InvalidOtp => message::INVALID_OTP,
            Self::MissingUsername => message::MISSING_USERNAME,
            Self::MissingPassword => message::MISSING_PASSWORD,
            Self::PasswordMismatch => message::PASSWORD_MISMATCH,
            Self::PasswordPolicy => message::PASSWORD_POLICY,
            Self::SessionExpired => message::SESSION_EXPIRED,
            Self::AuthenticationFailed => message::AUTHENTICATION_FAILED,
            Self::InvalidRequest => message::INVALID_REQUEST,
            Self::AccessDenied => message::ACCESS_DENIED,
            Self::EmailSent => message::EMAIL_SENT,
            Self::ResendTooSoon => message::RESEND_TOO_SOON,
            Self::EmailVerified => message::EMAIL_VERIFIED,
            Self::AccountUpdated => message::ACCOUNT_UPDATED,
            Self::ExpiredLink => message::EXPIRED_LINK,
            Self::IdentityProviderFailed => message::IDENTITY_PROVIDER_FAILED,
        }
    }
}

impl From<Failure> for Message {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::UserDisabled => Self::AccountDisabled,
            Failure::UserLocked => Self::AccountTemporarilyLocked,
            Failure::AccessDenied(_) => Self::AccessDenied,
            Failure::UnknownUser | Failure::CredentialSetupRequired | Failure::NotAuthenticated => {
                Self::AuthenticationFailed
            }
        }
    }
}
