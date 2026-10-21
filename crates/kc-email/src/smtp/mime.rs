use lettre::Message;
use lettre::address::{Address, Envelope};
use lettre::message::{Mailbox as Recipient, MessageBuilder, MultiPart};

use crate::error::{EmailError, EmailErrorKind, EmailResult};
use crate::message::{Email, HeaderText, Mailbox};

/// The MIME message for `email`: `multipart/alternative` with the text body first. The
/// envelope sender is `envelope_from`, or else the `From` address.
pub(super) fn message(email: &Email, envelope_from: Option<&Address>) -> EmailResult<Message> {
    let from = mailbox(&email.from)?;
    let to = mailbox(&email.to)?;
    let envelope = Envelope::new(
        Some(envelope_from.unwrap_or(&from.email).clone()),
        vec![to.email.clone()],
    )
    .map_err(invalid)?;
    let builder = Message::builder()
        .envelope(envelope)
        .from(from)
        .to(to)
        .subject(email.content.subject.as_str());
    email
        .reply_to
        .as_ref()
        .map(mailbox)
        .transpose()?
        .into_iter()
        .fold(builder, MessageBuilder::reply_to)
        .multipart(MultiPart::alternative_plain_html(
            email.content.text.clone(),
            email.content.html.clone(),
        ))
        .map_err(invalid)
}

pub(super) fn address(address: &kc_model::Email) -> EmailResult<Address> {
    address.as_str().parse().map_err(invalid)
}

fn mailbox(mailbox: &Mailbox) -> EmailResult<Recipient> {
    address(&mailbox.address).map(|address| {
        Recipient::new(
            mailbox
                .name
                .as_ref()
                .map(HeaderText::as_str)
                .map(str::to_owned),
            address,
        )
    })
}

fn invalid(err: impl std::error::Error + Send + Sync + 'static) -> EmailError {
    EmailError::new(EmailErrorKind::InvalidMessage, err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::Content;

    fn mailbox(raw: &str) -> Mailbox {
        Mailbox::new(kc_model::Email::parse(raw).unwrap())
    }

    fn email() -> Email {
        Email::new(
            mailbox("noreply@example.com").with_name("ACME"),
            mailbox("user@example.com"),
            Content {
                subject: HeaderText::new("Hello"),
                text: "plain".to_owned(),
                html: "<p>rich</p>".to_owned(),
            },
        )
    }

    #[test]
    fn envelope_sender_defaults_to_from() {
        let parse = |raw: &str| raw.parse::<Address>().unwrap();
        let bounce = parse("bounce@example.com");
        let own = message(&email(), None).unwrap();
        let explicit = message(&email(), Some(&bounce)).unwrap();
        assert_eq!(own.envelope().from(), Some(&parse("noreply@example.com")));
        assert_eq!(explicit.envelope().from(), Some(&bounce));
        assert_eq!(explicit.envelope().to(), [parse("user@example.com")]);
    }

    #[test]
    fn addresses_lettre_rejects_are_invalid_messages() {
        let odd = Email {
            to: mailbox("user\"quoted\"@example.com"),
            ..email()
        };
        assert_eq!(
            message(&odd, None).unwrap_err().kind(),
            EmailErrorKind::InvalidMessage
        );
    }
}
