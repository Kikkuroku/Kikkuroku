//! Test doubles for code that sends e-mails.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    reason = "test support fails the test by panicking"
)]

use std::sync::Arc;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use imbl::Vector;
use kc_model::realm::SmtpSettings;

use crate::error::{EmailError, EmailErrorKind, EmailResult};
use crate::message::Email;
use crate::sender::{EmailSender, SenderSource};

/// Records e-mails instead of sending them; clones share the record.
#[derive(Debug, Clone, Default)]
pub struct RecordingSender {
    sent: Arc<ArcSwap<Vector<Email>>>,
}

impl RecordingSender {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Every e-mail sent so far, oldest first.
    pub fn sent(&self) -> Vec<Email> {
        self.sent.load().iter().cloned().collect()
    }
}

#[async_trait]
impl EmailSender for RecordingSender {
    async fn send(&self, email: &Email) -> EmailResult<()> {
        self.sent
            .rcu(|sent| Vector::clone(sent) + Vector::unit(email.clone()));
        Ok(())
    }
}

/// Every realm's e-mails go to the same record, whatever its mail settings.
impl SenderSource for RecordingSender {
    fn sender(&self, _: &SmtpSettings) -> EmailResult<Arc<dyn EmailSender>> {
        Ok(Arc::new(self.clone()))
    }
}

/// Fails every e-mail with an error of one kind, e.g. to test retries.
#[derive(Debug, Clone, Copy)]
pub struct FailingSender {
    kind: EmailErrorKind,
}

impl FailingSender {
    #[must_use]
    pub fn new(kind: EmailErrorKind) -> Self {
        Self { kind }
    }
}

#[async_trait]
impl EmailSender for FailingSender {
    async fn send(&self, _: &Email) -> EmailResult<()> {
        Err(EmailError::new(self.kind, FAILURE))
    }
}

impl SenderSource for FailingSender {
    fn sender(&self, _: &SmtpSettings) -> EmailResult<Arc<dyn EmailSender>> {
        Ok(Arc::new(*self))
    }
}

/// What a [`FailingSender`]'s errors say.
pub const FAILURE: &str = "the test sender fails every e-mail";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{Content, HeaderText, Mailbox};

    fn email(subject: &str) -> Email {
        let mailbox = Mailbox::new(kc_model::Email::parse("user@example.com").unwrap());
        Email::new(
            mailbox.clone(),
            mailbox,
            Content {
                subject: HeaderText::new(subject),
                text: String::new(),
                html: String::new(),
            },
        )
    }

    #[tokio::test]
    async fn clones_share_the_record() {
        let sender = RecordingSender::new();
        let clone = sender.clone();
        sender.send(&email("first")).await.unwrap();
        clone.send(&email("second")).await.unwrap();
        assert_eq!(
            sender
                .sent()
                .iter()
                .map(|email| email.content.subject.as_str())
                .collect::<Vec<_>>(),
            ["first", "second"]
        );
    }
}
