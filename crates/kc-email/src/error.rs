use std::error::Error;
use std::fmt;

/// Why an e-mail could not be rendered or sent. `Display` never contains credentials.
#[derive(Debug)]
pub struct EmailError {
    kind: EmailErrorKind,
    source: Box<dyn Error + Send + Sync>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EmailErrorKind {
    /// A template or message bundle is missing, malformed or fails to render.
    Template,
    /// An address or header cannot be put into a message.
    InvalidMessage,
    /// The mail settings cannot be used as they are.
    Configuration,
    /// The server is unreachable or failed temporarily.
    Unavailable,
    /// The server did not complete the exchange in time.
    Timeout,
    /// The TLS handshake or the certificate verification failed.
    Tls,
    /// The server lacks something the settings require, e.g. STARTTLS or a common
    /// authentication mechanism.
    Unsupported,
    /// The server or the token endpoint refused the credentials.
    Unauthenticated,
    /// The server permanently refused the sender, a recipient or the message.
    Rejected,
    /// The server's answer is not valid SMTP.
    Protocol,
}

impl EmailError {
    pub fn kind(&self) -> EmailErrorKind {
        self.kind
    }

    /// Whether sending the same e-mail again later may succeed.
    pub fn is_transient(&self) -> bool {
        matches!(
            self.kind,
            EmailErrorKind::Unavailable | EmailErrorKind::Timeout
        )
    }

    /// An error of `kind`; `source` must not contain credentials.
    pub fn new(kind: EmailErrorKind, source: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self {
            kind,
            source: source.into(),
        }
    }
}

impl fmt::Display for EmailError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.source.fmt(f)
    }
}

impl Error for EmailError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.source.as_ref())
    }
}

pub type EmailResult<T> = Result<T, EmailError>;
