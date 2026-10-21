use kc_model::realm::SmtpSettings;

use crate::vocabulary::separator;

/// Text for a header field: runs of whitespace, line breaks included, become one space.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HeaderText(String);

impl HeaderText {
    #[must_use]
    pub fn new(text: &str) -> Self {
        Self(
            text.split_whitespace()
                .collect::<Vec<_>>()
                .join(separator::WORD),
        )
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An address with the name mail clients show for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mailbox {
    pub address: kc_model::Email,
    pub name: Option<HeaderText>,
}

impl Mailbox {
    #[must_use]
    pub fn new(address: kc_model::Email) -> Self {
        Self {
            address,
            name: None,
        }
    }

    #[must_use]
    pub fn with_name(self, name: &str) -> Self {
        Self {
            name: Some(HeaderText::new(name)),
            ..self
        }
    }
}

/// What an e-mail says; both bodies carry the same content and mail clients pick one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Content {
    pub subject: HeaderText,
    pub text: String,
    pub html: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Email {
    pub from: Mailbox,
    pub to: Mailbox,
    pub reply_to: Option<Mailbox>,
    pub content: Content,
}

impl Email {
    #[must_use]
    pub fn new(from: Mailbox, to: Mailbox, content: Content) -> Self {
        Self {
            from,
            to,
            reply_to: None,
            content,
        }
    }

    /// Sender and reply-to as the realm's mail settings name them.
    #[must_use]
    pub fn from_realm(settings: &SmtpSettings, to: Mailbox, content: Content) -> Self {
        let from = Mailbox {
            address: settings.from.clone(),
            name: settings.from_display_name.as_deref().map(HeaderText::new),
        };
        Self {
            reply_to: settings.reply_to.clone().map(Mailbox::new),
            ..Self::new(from, to, content)
        }
    }

    #[must_use]
    pub fn with_reply_to(self, reply_to: Mailbox) -> Self {
        Self {
            reply_to: Some(reply_to),
            ..self
        }
    }
}

#[cfg(test)]
mod tests {
    use kc_model::realm::SmtpEncryption;

    use super::*;

    fn address(raw: &str) -> kc_model::Email {
        kc_model::Email::parse(raw).unwrap()
    }

    #[test]
    fn header_text_stays_on_one_line() {
        assert_eq!(
            HeaderText::new(" Reset\r\nBcc: victim@example.com \t now ").as_str(),
            "Reset Bcc: victim@example.com now"
        );
    }

    #[test]
    fn realm_settings_name_sender_and_reply_to() {
        let settings = SmtpSettings {
            host: "smtp.example.com".to_owned(),
            port: 465,
            encryption: SmtpEncryption::Tls,
            auth: None,
            from: address("noreply@example.com"),
            from_display_name: Some("ACME\nIdentity".to_owned()),
            reply_to: Some(address("support@example.com")),
            envelope_from: None,
        };
        let content = Content {
            subject: HeaderText::new("Hello"),
            text: String::new(),
            html: String::new(),
        };
        let email = Email::from_realm(
            &settings,
            Mailbox::new(address("user@example.com")),
            content,
        );
        assert_eq!(email.from.address, address("noreply@example.com"));
        assert_eq!(
            email.from.name.as_ref().map(HeaderText::as_str),
            Some("ACME Identity")
        );
        assert_eq!(
            email.reply_to.map(|mailbox| mailbox.address),
            Some(address("support@example.com"))
        );
    }
}
