use std::borrow::Cow;
use std::collections::BTreeMap;
use std::iter;

use kc_authn::{
    AuthenticatorChoice, CredentialChoice, Duplicate, FormError, FormField, Message,
    OrganizationChoice, Page, Widget,
};
use kc_core::PolicyViolation;
use kc_model::realm::InputKind;
use kc_model::{CredentialKind, Email, Secret, StringMap, Violation};
use serde::Serialize;

use crate::vocabulary::{autocomplete, input};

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
    },
}

/// A way to authenticate the user may choose.
#[derive(Debug, Serialize)]
pub(crate) struct AuthenticatorModel {
    step: String,
    label: &'static str,
}

impl AuthenticatorModel {
    fn of(choice: &AuthenticatorChoice) -> Self {
        Self {
            step: choice.step.to_string(),
            label: choice.label,
        }
    }
}

/// A credential the user may choose.
#[derive(Debug, Serialize)]
pub(crate) struct CredentialModel<'a> {
    id: String,
    label: Option<&'a str>,
    selected: bool,
}

impl<'a> CredentialModel<'a> {
    fn of(choice: &'a CredentialChoice, selected: Option<&kc_model::CredentialId>) -> Self {
        Self {
            id: choice.id.to_string(),
            label: choice.label.as_deref(),
            selected: selected == Some(&choice.id),
        }
    }
}

/// An organization the user may choose.
#[derive(Debug, Serialize)]
pub(crate) struct OrganizationModel<'a> {
    alias: &'a str,
    name: &'a str,
}

impl<'a> OrganizationModel<'a> {
    fn of(choice: &'a OrganizationChoice) -> Self {
        Self {
            alias: &choice.alias,
            name: &choice.name,
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct ViolationModel {
    key: String,
    value: String,
}

/// An input of a form page.
#[derive(Debug, Serialize)]
pub(crate) struct FieldModel<'a> {
    name: &'a str,
    label: String,
    required: bool,
    value: Option<&'a str>,
    autocomplete: Option<&'static str>,
    /// The element: `input`, `textarea`, `select` or `radio` (a group of radio buttons).
    control: &'static str,
    /// The `type` of an `input`.
    input_type: &'static str,
    placeholder: Option<String>,
    helper_before: Option<String>,
    helper_after: Option<String>,
    options: Vec<OptionModel<'a>>,
    /// What to show above the field when it starts a run of fields of one group.
    group: Option<GroupModel>,
}

#[derive(Debug, Serialize)]
pub(crate) struct OptionModel<'a> {
    value: &'a str,
    label: String,
    selected: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct GroupModel {
    header: Option<String>,
    description: Option<String>,
}

/// A problem with a form field: the message key and its arguments.
#[derive(Debug, Serialize)]
pub(crate) struct ErrorModel<'a> {
    field: &'a str,
    key: Cow<'a, str>,
    args: Vec<String>,
}

fn key(message: Option<Message>) -> Option<&'static str> {
    message.map(Message::key)
}

impl<'a> PageModel<'a> {
    /// `messages` name the fields of form pages.
    fn otp(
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
            other => Self::of_action(other, messages),
        }
    }

    /// The model of a page that sets something up, asks a question or reports on the login.
    fn of_action(page: &'a Page, messages: &StringMap) -> Self {
        match page {
            Page::RegisterSecurityKey { options, message } => {
                Self::webauthn(false, json(options), *message)
            }
            Page::RegisterPasskey { options, message } => {
                Self::webauthn(true, json(options), *message)
            }
            Page::ConfigureRecoveryCodes { codes, message } => Self::RecoveryCodes {
                codes: codes.iter().map(Secret::expose).collect(),
                message: key(*message),
            },
            Page::UpdatePassword {
                message,
                violations,
            } => Self::UpdatePassword {
                message: key(*message),
                violations: violations.iter().copied().map(ViolationModel::of).collect(),
            },
            Page::ConfigureTotp {
                secret,
                provisioning_uri,
                message,
            } => Self::ConfigureTotp {
                secret: secret.expose(),
                provisioning_uri,
                qr_code: qr_svg(provisioning_uri),
                message: key(*message),
            },
            Page::Consent { client, scopes } => Self::Consent { client, scopes },
            Page::JoinOrganization { organization } => Self::JoinOrganization { organization },
            Page::SelectOrganization { organizations } => Self::SelectOrganization {
                organizations: organizations.iter().map(OrganizationModel::of).collect(),
            },
            Page::EmailSent | Page::Terms | Page::DeleteAccount => Self::Message { message: None },
            Page::DeleteCredential { kind, label } => {
                Self::delete_credential(*kind, label.as_deref(), messages)
            }
            Page::UpdateEmail {
                attributes,
                pending,
                message,
                errors,
            } => Self::UpdateEmail {
                attributes: attributes
                    .iter()
                    .map(|field| FieldModel::of(field, attributes, messages, false))
                    .collect(),
                errors: errors
                    .iter()
                    .map(|error| ErrorModel::of(error, attributes, messages))
                    .collect(),
                pending: pending.as_ref().map(Email::as_str),
                message: key(*message),
            },
            Page::VerifyEmail { address, message } => Self::VerifyEmail {
                address: address.as_str(),
                message: key(*message),
            },
            Page::Register {
                attributes,
                terms,
                human_check,
                errors,
            } => Self::form(
                attributes,
                Extras {
                    terms: *terms,
                    human_check: human_check.as_deref().map(WidgetModel::from),
                },
                errors,
                messages,
            ),
            Page::ReviewProfile { attributes, errors }
            | Page::UpdateProfile { attributes, errors } => {
                Self::form(attributes, Extras::default(), errors, messages)
            }
            Page::HumanCheck { widget, message } => Self::HumanCheck {
                widget: widget.as_ref().into(),
                message: key(*message),
            },
            Page::ConfirmLink {
                provider,
                duplicate,
            } => Self::confirm_link(provider, duplicate, messages),
            Page::ConfirmCertificate { subject, username } => {
                Self::ConfirmCertificate { subject, username }
            }
            Page::LinkEmailSent { provider, address } => Self::LinkEmailSent {
                provider,
                address: address.as_str(),
            },
            _ => Self::Message {
                message: Some(Message::AuthenticationFailed.key()),
            },
        }
    }
}

impl<'a> PageModel<'a> {
    /// A WebAuthn ceremony with its options as JSON.
    fn webauthn(passkey: bool, options: String, message: Option<Message>) -> Self {
        Self::WebAuthn {
            passkey,
            options,
            message: key(message),
        }
    }

    /// The credential as the user named it, else its kind's text.
    fn delete_credential(kind: CredentialKind, label: Option<&str>, messages: &StringMap) -> Self {
        Self::DeleteCredential {
            label: label
                .or_else(|| messages.get(kind.as_str()).map(String::as_str))
                .unwrap_or(kind.as_str())
                .to_owned(),
        }
    }

    fn confirm_link(provider: &'a str, duplicate: &'a Duplicate, messages: &StringMap) -> Self {
        Self::ConfirmLink {
            provider,
            attribute: label(duplicate.attribute, &[], messages),
            value: &duplicate.value,
        }
    }

    /// A form of profile attributes with `extras`, and what is wrong with them.
    fn form(
        attributes: &'a [FormField],
        extras: Extras<'a>,
        errors: &'a [FormError],
        messages: &StringMap,
    ) -> Self {
        Self::Register {
            attributes: field_models(attributes, messages),
            terms: extras.terms,
            human_check: extras.human_check,
            errors: errors
                .iter()
                .map(|error| ErrorModel::of(error, attributes, messages))
                .collect(),
        }
    }
}

/// What a profile form asks for besides the attributes.
#[derive(Debug, Default)]
struct Extras<'a> {
    terms: bool,
    human_check: Option<WidgetModel<'a>>,
}

/// A human check as the page shows it: the element the vendor's script turns into the
/// challenge, by its class and `data-*` attributes.
#[derive(Debug, Serialize)]
pub(crate) struct WidgetModel<'a> {
    script: &'a str,
    class: &'a str,
    data: &'a BTreeMap<String, String>,
}

impl<'a> From<&'a Widget> for WidgetModel<'a> {
    fn from(widget: &'a Widget) -> Self {
        Self {
            script: widget.script.as_str(),
            class: &widget.class,
            data: &widget.data,
        }
    }
}

/// WebAuthn options as the browser script reads them.
fn json(options: &impl Serialize) -> String {
    serde_json::to_string(options).unwrap_or_default()
}

/// Smallest QR module size in pixels.
const QR_MODULE_PIXELS: u32 = 4;

fn qr_svg(data: &str) -> Option<String> {
    qrcode::QrCode::new(data.as_bytes()).ok().map(|code| {
        code.render::<qrcode::render::svg::Color<'_>>()
            .min_dimensions(QR_MODULE_PIXELS, QR_MODULE_PIXELS)
            .build()
    })
}

/// What `name` is called: the theme's text for it, else the label the page gives, else the name.
fn label(name: &str, fields: &[FormField], messages: &StringMap) -> String {
    messages
        .get(name)
        .cloned()
        .or_else(|| {
            fields
                .iter()
                .find(|field| field.name == name)
                .and_then(|field| field.label.clone())
        })
        .unwrap_or_else(|| name.to_owned())
}

/// The inputs of `fields`, each group introduced where a run of its fields starts.
fn field_models<'a>(fields: &'a [FormField], messages: &StringMap) -> Vec<FieldModel<'a>> {
    let previous = iter::once(None).chain(fields.iter().map(Some));
    fields
        .iter()
        .zip(previous)
        .map(|(field, previous)| {
            let starts_group = previous.is_none_or(|previous| {
                previous.group.as_ref().map(|group| &group.name)
                    != field.group.as_ref().map(|group| &group.name)
            });
            FieldModel::of(field, fields, messages, starts_group)
        })
        .collect()
}

impl<'a> FieldModel<'a> {
    fn of(
        field: &'a FormField,
        fields: &[FormField],
        messages: &StringMap,
        starts_group: bool,
    ) -> Self {
        let input = &field.input;
        let (control, input_type) = control(input.kind, !input.options.is_empty());
        let text = |raw: &Option<String>| raw.as_deref().map(|raw| localized(raw, messages));
        Self {
            name: &field.name,
            label: label(&field.name, fields, messages),
            required: field.required,
            value: field.value.as_deref(),
            autocomplete: autocomplete::BY_ATTRIBUTE
                .iter()
                .find(|(name, _)| *name == field.name)
                .map(|(_, token)| *token),
            control,
            input_type,
            placeholder: text(&input.placeholder),
            helper_before: text(&input.helper_text_before),
            helper_after: text(&input.helper_text_after),
            options: input
                .options
                .iter()
                .map(|option| OptionModel {
                    value: &option.value,
                    label: option
                        .label
                        .as_deref()
                        .map_or_else(|| option.value.clone(), |label| localized(label, messages)),
                    selected: field.value.as_deref() == Some(option.value.as_str()),
                })
                .collect(),
            group: field
                .group
                .as_ref()
                .filter(|_| starts_group)
                .map(|group| GroupModel {
                    header: text(&group.header),
                    description: text(&group.description),
                }),
        }
    }
}

/// The control and the `input` type of `kind`; inputs offering options without any become
/// text inputs.
fn control(kind: InputKind, has_options: bool) -> (&'static str, &'static str) {
    match kind {
        InputKind::Select if has_options => (input::SELECT, input::NO_TYPE),
        InputKind::SelectRadioButtons if has_options => (input::RADIO, input::NO_TYPE),
        InputKind::Textarea => (input::TEXTAREA, input::NO_TYPE),
        InputKind::Email => (input::INPUT, input::EMAIL),
        InputKind::Tel => (input::INPUT, input::TEL),
        InputKind::Url => (input::INPUT, input::URL),
        InputKind::Number => (input::INPUT, input::NUMBER),
        InputKind::Range => (input::INPUT, input::RANGE),
        InputKind::DateTimeLocal => (input::INPUT, input::DATE_TIME_LOCAL),
        InputKind::Date => (input::INPUT, input::DATE),
        InputKind::Month => (input::INPUT, input::MONTH),
        InputKind::Week => (input::INPUT, input::WEEK),
        InputKind::Time => (input::INPUT, input::TIME),
        InputKind::Text | InputKind::Select | InputKind::SelectRadioButtons => {
            (input::INPUT, input::TEXT)
        }
    }
}

/// `raw`, or the theme's text for the key when it is a reference (`${key}`).
fn localized(raw: &str, messages: &StringMap) -> String {
    raw.strip_prefix(input::REFERENCE_START)
        .and_then(|rest| rest.strip_suffix(input::REFERENCE_END))
        .and_then(|key| messages.get(key))
        .map_or_else(|| raw.to_owned(), Clone::clone)
}

impl<'a> ErrorModel<'a> {
    /// Attribute messages receive the attribute's label as `{0}` and their parameters after it.
    fn of(error: &'a FormError, fields: &[FormField], messages: &StringMap) -> Self {
        let field = error.field();
        let (key, args) = match error {
            FormError::Attribute(problem) => (
                problem.key(),
                iter::once(label(field, fields, messages))
                    .chain(problem.arguments().into_iter().skip(1))
                    .collect(),
            ),
            FormError::Field { message, .. } => (Cow::Borrowed(message.key()), Vec::new()),
            FormError::Policy { violation, .. } => {
                let ViolationModel { key, value } = ViolationModel::of(*violation);
                (Cow::Owned(key), vec![value])
            }
            _ => (Cow::Borrowed(Message::InvalidRequest.key()), Vec::new()),
        };
        Self { field, key, args }
    }
}

impl ViolationModel {
    fn of(violation: PolicyViolation) -> Self {
        Self {
            key: violation.key().into_owned(),
            value: violation.arguments().into_iter().next().unwrap_or_default(),
        }
    }
}

/// A form a page posts on its own.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct FormModel<'a> {
    pub(crate) action: &'a str,
    pub(crate) fields: &'a [(String, String)],
}
