use kc_core::{FieldError, PolicyViolation};
use kc_crypto::webauthn::{CreationOptions, RequestOptions};
use kc_model::realm::InputKind;
use kc_model::{
    Alias, CredentialId, CredentialKind, Email, FlowStepId, MessageKey, Secret, StringMap, User,
    UserId, UserSessionId,
};

use crate::component::ComponentPage;
use crate::human::Widget;
use crate::notification::Notification;
use crate::required_action::ActionEvent;

/// What a step reports back to the flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Succeeded; `Some` identifies the user.
    Success(Option<User>),
    /// Succeeded by verifying one of the user's credentials of `kind`; `Some` identifies the
    /// user.
    Verified {
        user: Option<User>,
        kind: CredentialKind,
    },
    /// The user gave `username`, which names `user` (`None`: nobody). Succeeds either way, so
    /// that unknown names look like known ones; later steps reject users who are nobody.
    Identified {
        username: String,
        user: Option<User>,
    },
    /// Knows the user from an earlier authentication that is not enough for this login: the
    /// step did not succeed, later steps authenticate the user further (step-up).
    Recognized(User),
    /// Show the page and wait for the user's answer; `notes` are kept on the authentication
    /// session for the answer (e.g. a WebAuthn challenge).
    Challenge { page: Page, notes: StringMap },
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
    /// Did not apply; the flow goes on without it, keeping `notes` for later steps (e.g. the
    /// name the user gave).
    Passed { notes: StringMap },
    /// Succeeded, keeping `notes` for later steps (e.g. a profile the user reviewed).
    Recorded { notes: StringMap },
    /// Starts the flow over with `notes` added: no progress, no user, nothing proved (e.g. to
    /// review a profile again). A run starts over at most once.
    Restart { notes: StringMap },
    /// `then`, recording `event`, e.g. the lockout a failed attempt caused.
    Recording {
        event: ActionEvent,
        then: Box<Outcome>,
    },
    /// `then`, ending the user's `sessions`, e.g. to keep within a session limit.
    Ending {
        sessions: Vec<UserSessionId>,
        then: Box<Outcome>,
    },
    /// `then`, after rejecting an answer given for `user`, e.g. their wrong password; the
    /// failed login's event names them although the flow did not identify them.
    Rejected { user: UserId, then: Box<Outcome> },
}

/// Where a step sends the browser instead of showing a page.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Redirect {
    /// To sign in at the identity provider with this alias.
    IdentityProvider(Alias),
}

impl Outcome {
    /// Shows `page` without keeping notes.
    pub fn page(page: Page) -> Self {
        Self::Challenge {
            page,
            notes: StringMap::new(),
        }
    }

    /// The outcome, after rejecting an answer given for `user` when there is one.
    #[must_use]
    pub fn rejecting(self, user: Option<UserId>) -> Self {
        match user {
            Some(user) => Self::Rejected {
                user,
                then: Box::new(self),
            },
            None => self,
        }
    }

    /// The outcome, recording `event` when there is one.
    #[must_use]
    pub fn recording(self, event: Option<ActionEvent>) -> Self {
        match event {
            Some(event) => Self::Recording {
                event,
                then: Box::new(self),
            },
            None => self,
        }
    }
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
    /// `passkey` offers passkeys through the browser's autofill (conditional mediation).
    Login {
        username: Option<String>,
        message: Option<Message>,
        passkey: Option<Box<RequestOptions>>,
    },
    /// Asks who is signing in; `passkey` as on [`Page::Login`].
    Username {
        username: Option<String>,
        message: Option<Message>,
        passkey: Option<Box<RequestOptions>>,
    },
    /// Asks for the password of `username`, the name given earlier.
    Password {
        username: String,
        message: Option<Message>,
    },
    /// Lists the other ways to authenticate the user may choose from.
    SelectAuthenticator {
        options: Vec<AuthenticatorChoice>,
    },
    /// Asks for a one-time code of the OTP credential `selected`; `credentials` lists the
    /// user's OTP credentials to choose from when they have several.
    Otp {
        credentials: Vec<CredentialChoice>,
        selected: Option<CredentialId>,
        message: Option<Message>,
    },
    /// Asks for a security key of the user (second factor).
    SecurityKey {
        options: Box<RequestOptions>,
        message: Option<Message>,
    },
    /// Asks for a passkey, which also tells who the user is.
    Passkey {
        options: Box<RequestOptions>,
        message: Option<Message>,
    },
    /// Asks for one of the user's unused recovery codes.
    RecoveryCode {
        message: Option<Message>,
    },
    UpdatePassword {
        current: CurrentPassword,
        message: Option<Message>,
        violations: Vec<PolicyViolation>,
    },
    ConfigureTotp {
        secret: Secret,
        provisioning_uri: String,
        message: Option<Message>,
    },
    RegisterSecurityKey {
        options: Box<CreationOptions>,
        message: Option<Message>,
    },
    RegisterPasskey {
        options: Box<CreationOptions>,
        message: Option<Message>,
    },
    /// Shows new recovery codes once; the user confirms having saved them.
    ConfigureRecoveryCodes {
        codes: Vec<Secret>,
        message: Option<Message>,
    },
    /// Asks the user to let `client` access `scopes` (their consent texts) at `resources`, for
    /// as long as `lasting` says; `message` warns about a client no administrator reviewed.
    Consent {
        client: String,
        scopes: Vec<String>,
        resources: Vec<String>,
        lasting: ConsentLasting,
        message: Option<Message>,
    },
    /// Asks the user to accept the realm's terms and conditions.
    Terms,
    /// Asks whether to delete the user's credential of `kind`, called `label` when the user
    /// named it.
    DeleteCredential {
        kind: CredentialKind,
        label: Option<String>,
    },
    /// Asks whether to delete the user's account for good.
    DeleteAccount,
    /// The user's profile to complete or correct, and what is wrong with the last submission.
    UpdateProfile {
        attributes: Vec<FormField>,
        errors: Vec<FormError>,
    },
    /// Asks the user whether to join `organization`, which invited them.
    JoinOrganization {
        organization: String,
    },
    /// Asks which of their organizations the user signs in for.
    SelectOrganization {
        organizations: Vec<OrganizationChoice>,
    },
    /// The registration form: the profile attributes a new user fills in, the password fields,
    /// and what is wrong with the last submission.
    Register {
        attributes: Vec<FormField>,
        /// The form asks the user to accept the terms and conditions.
        terms: bool,
        /// The form asks the user to prove they are a person.
        human_check: Option<Box<Widget>>,
        errors: Vec<FormError>,
    },
    /// Asks the user to prove they are a person.
    HumanCheck {
        widget: Box<Widget>,
        message: Option<Message>,
    },
    /// Asks for the username or e-mail address of the account whose credentials to reset.
    ResetCredentials {
        username: Option<String>,
        message: Option<Message>,
    },
    /// Tells the user that an e-mail with further instructions is on its way.
    EmailSent,
    /// Asks for a new e-mail address in `attributes`, the update e-mail context's only field;
    /// with `pending`, a link to confirm that address was sent and the page waits for it to be
    /// opened.
    UpdateEmail {
        attributes: Vec<FormField>,
        pending: Option<Email>,
        message: Option<Message>,
        errors: Vec<FormError>,
    },
    /// Asks the user to open the link sent to `address`; answering the page asks for another
    /// e-mail.
    VerifyEmail {
        address: Email,
        message: Option<Message>,
    },
    /// Shows the profile an identity provider brought for a new account, to complete or
    /// correct it.
    ReviewProfile {
        attributes: Vec<FormField>,
        errors: Vec<FormError>,
    },
    /// Asks whether to sign in as `username` with the TLS client certificate of `subject`.
    ConfirmCertificate {
        subject: String,
        username: String,
    },
    /// Tells the user signing in through `provider` that an account with the same `duplicate`
    /// exists, and asks whether to link to it or to review the profile.
    ConfirmLink {
        provider: String,
        duplicate: Duplicate,
    },
    /// Tells the user that the link to confirm their account's link to `provider` was sent to
    /// `address`.
    LinkEmailSent {
        provider: String,
        address: Email,
    },
    Error {
        message: Message,
    },
    /// A page a step component describes.
    Component(ComponentPage),
}

/// The attribute and value of a new account that an existing account has already.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Duplicate {
    /// The user profile attribute, `email` or `username`.
    pub attribute: &'static str,
    pub value: String,
}

/// A way to authenticate the user may choose: answering with its `step` chooses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatorChoice {
    pub step: FlowStepId,
    /// The message key naming it.
    pub label: &'static str,
}

/// A credential of the user a page lets them choose: answering with its `id` chooses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialChoice {
    pub id: CredentialId,
    /// The name the user gave it.
    pub label: Option<String>,
}

/// An organization the user may choose: answering with its `alias` chooses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizationChoice {
    pub alias: String,
    pub name: String,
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
    /// How to ask for the value.
    pub input: FieldInput,
    /// The attribute group the field belongs to.
    pub group: Option<FieldGroup>,
}

/// How a form asks for a field's value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FieldInput {
    pub kind: InputKind,
    pub placeholder: Option<String>,
    /// Shown above the input.
    pub helper_text_before: Option<String>,
    /// Shown below the input.
    pub helper_text_after: Option<String>,
    /// The values to choose from, when `kind` offers options.
    pub options: Vec<FieldOption>,
}

/// A value a field offers; themes fall back to a text for it, then to the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldOption {
    pub value: String,
    pub label: Option<String>,
}

/// An attribute group with what themes show above its first field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldGroup {
    pub name: String,
    pub header: Option<String>,
    pub description: Option<String>,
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

/// How long the access a consent page asks for lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentLasting {
    /// While the user stays signed in.
    Session,
    /// Until the user revokes it: offline access outlives signing out.
    UntilRevoked,
}

/// Whether a new password is set only together with the current one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CurrentPassword {
    Asked,
    NotAsked,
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
    /// The current password given to change it is wrong.
    InvalidCurrentPassword,
    /// The password is the user federation provider's, which the realm does not change.
    PasswordReadOnly,
    SessionExpired,
    AuthenticationFailed,
    InvalidRequest,
    AccessDenied,
    /// An e-mail with further instructions is on its way.
    EmailSent,
    /// Another e-mail was asked for too soon after the last one.
    ResendTooSoon,
    EmailVerified,
    /// The e-mail address changed to the one a link was opened from.
    EmailUpdated,
    AccountUpdated,
    /// An e-mail link expired, was used already or is not valid.
    ExpiredLink,
    /// Signing in through an identity provider failed.
    IdentityProviderFailed,
    /// A security key or passkey answer did not verify.
    InvalidWebAuthn,
    /// The browser could not use an authenticator (none present, cancelled, timed out).
    WebAuthnUnavailable,
    WebAuthnRegistrationFailed,
    WebAuthnAlreadyRegistered,
    /// The realm does not accept this authenticator model.
    AuthenticatorNotAllowed,
    InvalidRecoveryCode,
    RecoveryCodesNotSaved,
    /// An invitation is for an e-mail address the signed-in user does not have.
    InvitationForAnotherAddress,
    AccountDeleted,
    /// The registration form was sent without accepting the terms and conditions.
    TermsRequired,
    /// The realm does not let users register (`prompt=create`).
    RegistrationNotAllowed,
    /// The answer to a human check was missing or did not come from a person.
    HumanCheckFailed,
    /// The client asking for consent registered itself, without a token.
    UnreviewedClient,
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
            Self::PasswordReadOnly => message::PASSWORD_READ_ONLY,
            Self::InvalidCurrentPassword => message::INVALID_CURRENT_PASSWORD,
            Self::TermsRequired => message::TERMS_REQUIRED,
            Self::RegistrationNotAllowed => message::REGISTRATION_NOT_ALLOWED,
            Self::HumanCheckFailed => message::HUMAN_CHECK_FAILED,
            Self::PasswordPolicy => message::PASSWORD_POLICY,
            Self::SessionExpired => message::SESSION_EXPIRED,
            Self::AuthenticationFailed => message::AUTHENTICATION_FAILED,
            Self::InvalidRequest => message::INVALID_REQUEST,
            Self::AccessDenied => message::ACCESS_DENIED,
            Self::EmailSent => message::EMAIL_SENT,
            Self::ResendTooSoon => message::RESEND_TOO_SOON,
            Self::EmailVerified => message::EMAIL_VERIFIED,
            Self::EmailUpdated => message::EMAIL_UPDATED,
            Self::AccountUpdated => message::ACCOUNT_UPDATED,
            Self::ExpiredLink => message::EXPIRED_LINK,
            Self::IdentityProviderFailed => message::IDENTITY_PROVIDER_FAILED,
            Self::InvalidWebAuthn => message::INVALID_WEBAUTHN,
            Self::WebAuthnUnavailable => message::WEBAUTHN_UNAVAILABLE,
            Self::WebAuthnRegistrationFailed => message::WEBAUTHN_REGISTRATION_FAILED,
            Self::WebAuthnAlreadyRegistered => message::WEBAUTHN_ALREADY_REGISTERED,
            Self::AuthenticatorNotAllowed => message::AUTHENTICATOR_NOT_ALLOWED,
            Self::InvalidRecoveryCode => message::INVALID_RECOVERY_CODE,
            Self::RecoveryCodesNotSaved => message::RECOVERY_CODES_NOT_SAVED,
            Self::InvitationForAnotherAddress => message::INVITATION_FOR_ANOTHER_ADDRESS,
            Self::AccountDeleted => message::ACCOUNT_DELETED,
            Self::UnreviewedClient => message::UNREVIEWED_CLIENT,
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
