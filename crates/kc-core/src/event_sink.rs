use std::error::Error;
use std::fmt;

use async_trait::async_trait;
use kc_model::Event;

/// Receives events from the event outbox, at least once each, after the transaction that
/// recorded them committed. Repeats carry the same event id.
#[async_trait]
pub trait EventSink: Send + Sync {
    async fn deliver(&self, event: &Event) -> Result<(), SinkError>;
}

/// Why a sink did not take an event.
#[derive(Debug)]
pub struct SinkError {
    kind: SinkErrorKind,
    message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SinkErrorKind {
    /// May pass on a later attempt, e.g. an unreachable receiver.
    Retryable,
    /// Fails the same way on every attempt.
    Permanent,
}

impl SinkError {
    pub fn retryable(message: impl fmt::Display) -> Self {
        Self::new(SinkErrorKind::Retryable, message)
    }

    pub fn permanent(message: impl fmt::Display) -> Self {
        Self::new(SinkErrorKind::Permanent, message)
    }

    fn new(kind: SinkErrorKind, message: impl fmt::Display) -> Self {
        Self {
            kind,
            message: message.to_string(),
        }
    }

    pub fn kind(&self) -> SinkErrorKind {
        self.kind
    }

    pub fn is_retryable(&self) -> bool {
        self.kind == SinkErrorKind::Retryable
    }
}

impl fmt::Display for SinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for SinkError {}
