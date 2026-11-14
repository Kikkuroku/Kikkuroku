#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

mod error;
mod message;
mod sender;
mod smtp;
mod templates;
#[cfg(feature = "testkit")]
#[allow(
    clippy::arithmetic_side_effects,
    reason = "test support fails by panicking"
)]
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
