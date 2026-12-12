mod actions;
mod choices;
mod component;
mod errors;
mod fields;
mod forms;
mod page;

use kc_authn::Message;
use serde::Serialize;

use self::choices::{AuthenticatorModel, CredentialModel, OrganizationModel};
use self::component::ComponentFieldModel;
use self::errors::{ErrorModel, ViolationModel};
use self::fields::FieldModel;
pub(crate) use self::forms::FormModel;
use self::forms::WidgetModel;

/// What a template sees as `page`.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub(crate) enum PageModel<'a> {
    Login {
        username: Option<&'a str>,
        message: Option<&'static str>,
        /// WebAuthn request options for passkey autofill, as JSON.
        passkey: Option<String>,
    },
    /// A WebAuthn ceremony; `options` as JSON.
    WebAuthn {
        passkey: bool,
        options: String,
        message: Option<&'static str>,
    },
    RecoveryCodes {
        codes: Vec<&'a str>,
        message: Option<&'static str>,
    },
    Message {
        message: Option<&'static str>,
    },
    /// Asks for a one-time code, offering the user's OTP credentials when they have several.
    Otp {
        credentials: Vec<CredentialModel<'a>>,
        message: Option<&'static str>,
    },
    UpdatePassword {
        /// Asks for the current password too.
        current_password: bool,
        message: Option<&'static str>,
        violations: Vec<ViolationModel>,
    },
    ConfigureTotp {
        secret: &'a str,
        provisioning_uri: &'a str,
        /// The provisioning URI as an SVG QR code.
        qr_code: Option<String>,
        message: Option<&'static str>,
    },
    FormPost {
        action: &'a str,
        fields: &'a [(String, String)],
    },
    Consent {
        client: &'a str,
        scopes: &'a [String],
        resources: &'a [String],
        until_revoked: bool,
        message: Option<&'static str>,
    },
    /// The credential to delete, as the user named it or by its kind.
    DeleteCredential {
        label: String,
    },
    JoinOrganization {
        organization: &'a str,
    },
    SelectOrganization {
        organizations: Vec<OrganizationModel<'a>>,
    },
    SelectAuthenticator {
        options: Vec<AuthenticatorModel>,
    },
    Problem {
        message: &'a str,
    },
    ConfirmLogout {
        confirmation: &'a str,
    },
    FrontchannelLogout {
        urls: Vec<&'a str>,
        redirect: Option<&'a str>,
        form: Option<FormModel<'a>>,
    },
    Register {
        attributes: Vec<FieldModel<'a>>,
        /// The form asks the user to accept the terms and conditions.
        terms: bool,
        human_check: Option<WidgetModel<'a>>,
        errors: Vec<ErrorModel<'a>>,
    },
    HumanCheck {
        widget: WidgetModel<'a>,
        message: Option<&'static str>,
    },
    VerifyEmail {
        address: &'a str,
        message: Option<&'static str>,
    },
    /// The form for a new e-mail address; `pending` is the address a link was sent to.
    UpdateEmail {
        attributes: Vec<FieldModel<'a>>,
        errors: Vec<ErrorModel<'a>>,
        pending: Option<&'a str>,
        message: Option<&'static str>,
    },
    /// Signing in as `username` with the certificate of `subject`.
    ConfirmCertificate {
        subject: &'a str,
        username: &'a str,
    },
    /// An account has the same `attribute` (its label) with `value`.
    ConfirmLink {
        provider: &'a str,
        attribute: String,
        value: &'a str,
    },
    LinkEmailSent {
        provider: &'a str,
        address: &'a str,
    },
    Info {
        message: &'static str,
        link: Option<&'a str>,
    },
    Confirm {
        key: &'a str,
        username: &'a str,
        address: Option<&'a str>,
    },
    /// A page a step component describes; its texts are shown as they are.
    Component {
        title: &'a str,
        message: Option<&'a str>,
        error: bool,
        fields: Vec<ComponentFieldModel<'a>>,
        submit: &'a str,
    },
}

fn key(message: Option<Message>) -> Option<&'static str> {
    message.map(Message::key)
}
