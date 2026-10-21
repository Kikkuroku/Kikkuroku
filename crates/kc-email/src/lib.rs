mod error;
mod message;
mod sender;
mod smtp;
#[cfg(feature = "testkit")]
pub mod testkit;
pub mod vocabulary;

pub use error::{EmailError, EmailErrorKind, EmailResult};
pub use message::{Content, Email, HeaderText, Mailbox};
pub use sender::EmailSender;
pub use smtp::{SmtpSender, Timeouts};
