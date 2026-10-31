mod error;
mod message;
mod sender;
mod smtp;
mod templates;
#[cfg(feature = "testkit")]
pub mod testkit;
mod token;
pub mod vocabulary;

pub use error::{EmailError, EmailErrorKind, EmailResult};
pub use message::{Content, Email, HeaderText, Mailbox};
pub use sender::{EmailSender, SenderSource};
pub use smtp::{SmtpSender, SmtpSenders, Timeouts, TrustAnchors};
pub use templates::{
    Audience, EmailRenderer, EmailTemplates, EventNotice, Notice, UnavailableTemplates,
};
pub use token::{NoSmtpTokens, Renewal, SmtpTokens};
