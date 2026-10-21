use async_trait::async_trait;

use crate::error::EmailResult;
use crate::message::Email;

/// Hands e-mails to a mail system.
#[async_trait]
pub trait EmailSender: Send + Sync {
    /// `Ok` means the mail system accepted the e-mail for delivery, not that it arrived.
    async fn send(&self, email: &Email) -> EmailResult<()>;
}
