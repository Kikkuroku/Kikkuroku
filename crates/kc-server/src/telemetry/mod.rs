//! Metrics: the Prometheus registry and the HTTP metrics layer. Metric labels have bounded
//! values: never tenant, realm, client or user identifiers.

pub(crate) mod http;
mod names;
mod prometheus;

use std::error::Error;
use std::fmt;

pub use self::prometheus::Metrics;

/// Telemetry could not be set up.
#[derive(Debug)]
pub struct TelemetryError {
    kind: TelemetryErrorKind,
    source: Box<dyn Error + Send + Sync>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TelemetryErrorKind {
    /// Another `metrics` recorder is installed, or the Prometheus recorder is misconfigured.
    Recorder,
}

impl TelemetryError {
    pub fn kind(&self) -> TelemetryErrorKind {
        self.kind
    }

    fn new(kind: TelemetryErrorKind, source: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self {
            kind,
            source: source.into(),
        }
    }

    pub(crate) fn recorder(message: String) -> Self {
        Self::new(TelemetryErrorKind::Recorder, message)
    }
}

impl fmt::Display for TelemetryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "telemetry setup failed ({:?}): {}",
            self.kind, self.source
        )
    }
}

impl Error for TelemetryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.source.as_ref())
    }
}
