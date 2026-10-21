use kc_authn::{Message, Page};
use kc_core::PolicyViolation;
use serde::Serialize;

use crate::vocabulary::violation;

/// What a template sees as `page`.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub(crate) enum PageModel<'a> {
    Login {
        username: Option<&'a str>,
        message: Option<&'static str>,
    },
    Message {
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
    Problem {
        message: &'a str,
    },
    ConfirmLogout {
        confirmation: &'a str,
    },
    FrontchannelLogout {
        urls: Vec<&'a str>,
        redirect: Option<&'a str>,
    },
}

#[derive(Debug, Serialize)]
pub(crate) struct ViolationModel {
    key: &'static str,
    value: String,
}

fn key(message: Option<Message>) -> Option<&'static str> {
    message.map(Message::key)
}

impl<'a> PageModel<'a> {
    pub(crate) fn of(page: &'a Page) -> Self {
        match page {
            Page::Login { username, message } | Page::Username { username, message } => {
                Self::Login {
                    username: username.as_deref(),
                    message: key(*message),
                }
            }
            Page::Password { username, message } => Self::Login {
                username: Some(username),
                message: key(*message),
            },
            Page::Otp { message } => Self::Message {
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
            Page::Error { message } => Self::Message {
                message: Some(message.key()),
            },
            _ => Self::Message {
                message: Some(Message::AuthenticationFailed.key()),
            },
        }
    }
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

impl ViolationModel {
    fn of(violation: PolicyViolation) -> Self {
        let (key, value) = match violation {
            PolicyViolation::TooShort { min } => (violation::TOO_SHORT, min.to_string()),
            PolicyViolation::TooLong { max } => (violation::TOO_LONG, max.to_string()),
            PolicyViolation::Digits { min } => (violation::DIGITS, min.to_string()),
            PolicyViolation::Lowercase { min } => (violation::LOWERCASE, min.to_string()),
            PolicyViolation::Uppercase { min } => (violation::UPPERCASE, min.to_string()),
            PolicyViolation::Special { min } => (violation::SPECIAL, min.to_string()),
            PolicyViolation::ContainsUsername => (violation::USERNAME, String::new()),
            PolicyViolation::ContainsEmail => (violation::EMAIL, String::new()),
            PolicyViolation::Pattern => (violation::PATTERN, String::new()),
        };
        Self { key, value }
    }
}
