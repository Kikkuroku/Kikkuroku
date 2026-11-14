use std::collections::BTreeMap;

use kc_authn::{Duplicate, FormError, FormField, Message, Widget};
use kc_model::{CredentialKind, Email, StringMap};
use serde::Serialize;

use super::errors::ErrorModel;
use super::fields::{FieldModel, field_models, label};
use super::{PageModel, key};

impl<'a> PageModel<'a> {
    /// A WebAuthn ceremony with its options as JSON.
    pub(super) fn webauthn(passkey: bool, options: String, message: Option<Message>) -> Self {
        Self::WebAuthn {
            passkey,
            options,
            message: key(message),
        }
    }

    /// The form for a new e-mail address, and the one waiting for its link, when one is.
    pub(super) fn update_email(
        attributes: &'a [FormField],
        pending: Option<&'a Email>,
        message: Option<Message>,
        errors: &'a [FormError],
        messages: &StringMap,
    ) -> Self {
        Self::UpdateEmail {
            attributes: attributes
                .iter()
                .map(|field| FieldModel::of(field, attributes, messages, false))
                .collect(),
            errors: errors
                .iter()
                .map(|error| ErrorModel::of(error, attributes, messages))
                .collect(),
            pending: pending.map(Email::as_str),
            message: key(message),
        }
    }

    /// The credential as the user named it, else its kind's text.
    pub(super) fn delete_credential(
        kind: CredentialKind,
        label: Option<&str>,
        messages: &StringMap,
    ) -> Self {
        Self::DeleteCredential {
            label: label
                .or_else(|| messages.get(kind.as_str()).map(String::as_str))
                .unwrap_or(kind.as_str())
                .to_owned(),
        }
    }

    pub(super) fn confirm_link(
        provider: &'a str,
        duplicate: &'a Duplicate,
        messages: &StringMap,
    ) -> Self {
        Self::ConfirmLink {
            provider,
            attribute: label(duplicate.attribute, &[], messages),
            value: &duplicate.value,
        }
    }

    /// A form of profile attributes with `extras`, and what is wrong with them.
    pub(super) fn form(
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
pub(super) struct Extras<'a> {
    pub(super) terms: bool,
    pub(super) human_check: Option<WidgetModel<'a>>,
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
pub(super) fn json(options: &impl Serialize) -> String {
    serde_json::to_string(options).unwrap_or_default()
}

/// Smallest QR module size in pixels.
const QR_MODULE_PIXELS: u32 = 4;

pub(super) fn qr_svg(data: &str) -> Option<String> {
    qrcode::QrCode::new(data.as_bytes()).ok().map(|code| {
        code.render::<qrcode::render::svg::Color<'_>>()
            .min_dimensions(QR_MODULE_PIXELS, QR_MODULE_PIXELS)
            .build()
    })
}

/// A form a page posts on its own.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct FormModel<'a> {
    pub(crate) action: &'a str,
    pub(crate) fields: &'a [(String, String)],
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn otp_secrets_become_svg_qr_codes() {
        let svg = qr_svg("otpauth://totp/acme:jane?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert!(svg.starts_with("<?xml") && svg.contains("<svg"), "{svg}");
    }

    #[test]
    fn options_are_written_as_json() {
        assert_eq!(json(&["a", "b"]), r#"["a","b"]"#);
    }
}
