//! Metrics, request tracing and the hooks handlers call to count domain events. Metric labels
//! have bounded values: never tenant, realm, client or user identifiers.

pub(crate) mod http;
mod names;
#[cfg(feature = "otel")]
pub(crate) mod otel;
mod prometheus;
pub(crate) mod request_id;
mod trace;

use std::error::Error;
use std::fmt;
use std::time::Duration;

use kc_model::{EventKind, GrantType};
use serde_json::Value;

use self::names::{label, metric, value};
pub use self::prometheus::{CacheStatistics, Metrics};
pub use self::trace::{Tracing, init_tracing};
pub(crate) use self::trace::{record_realm, record_response, request_span};

/// Records a token endpoint call: an issued token on success, and a login event when the grant
/// has one. `error` is the error code of a failed call.
pub(crate) fn token_request(grant: Option<GrantType>, error: Option<&'static str>) {
    if let (Some(grant), None) = (grant, error) {
        metrics::counter!(metric::TOKENS_ISSUED, label::GRANT_TYPE => grant.as_str()).increment(1);
    }
    grant
        .and_then(grant_event)
        .into_iter()
        .for_each(|kind| login_event(kind, error));
}

/// Counts a login event of `kind`; `error` is the error code of a failed call.
pub(crate) fn login_event(kind: EventKind, error: Option<&'static str>) {
    metrics::counter!(
        metric::LOGIN_EVENTS,
        label::EVENT => event_name(kind),
        label::ERROR => error.unwrap_or(value::NO_ERROR),
    )
    .increment(1);
}

pub(crate) fn purge_succeeded(removed: u64, took: Duration) {
    metrics::counter!(metric::PURGE_RUNS, label::OUTCOME => value::SUCCESS).increment(1);
    metrics::counter!(metric::PURGE_REMOVED).increment(removed);
    metrics::histogram!(metric::PURGE_DURATION).record(took);
}

pub(crate) fn purge_failed(took: Duration) {
    metrics::counter!(metric::PURGE_RUNS, label::OUTCOME => value::FAILURE).increment(1);
    metrics::histogram!(metric::PURGE_DURATION).record(took);
}

/// What the outbox job did with an e-mail it took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutboxOutcome {
    Sent,
    /// It failed and waits for its next attempt.
    Retried,
    /// It failed for good or too often and was removed.
    GivenUp,
}

pub(crate) fn outbox_email(outcome: OutboxOutcome) {
    let outcome = match outcome {
        OutboxOutcome::Sent => value::outbox::SENT,
        OutboxOutcome::Retried => value::outbox::RETRIED,
        OutboxOutcome::GivenUp => value::outbox::GIVEN_UP,
    };
    metrics::counter!(metric::OUTBOX_EMAILS, label::OUTCOME => outcome).increment(1);
}

/// The event Keycloak emits for a token request with `grant`.
const fn grant_event(grant: GrantType) -> Option<EventKind> {
    match grant {
        GrantType::AuthorizationCode => Some(EventKind::CodeToToken),
        GrantType::RefreshToken => Some(EventKind::RefreshToken),
        GrantType::ClientCredentials => Some(EventKind::ClientLogin),
        GrantType::TokenExchange => Some(EventKind::TokenExchange),
        GrantType::DeviceCode | GrantType::Ciba => None,
    }
}

/// The stored (serialized) name of `kind`.
fn event_name(kind: EventKind) -> String {
    match serde_json::to_value(kind) {
        Ok(Value::String(name)) => name,
        _ => value::UNKNOWN_EVENT.to_owned(),
    }
}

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
    /// Another `tracing` subscriber is installed.
    Subscriber,
    /// The OTLP span exporter failed to start or to flush.
    Exporter,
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

    pub(crate) fn subscriber(err: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self::new(TelemetryErrorKind::Subscriber, err)
    }

    #[cfg(feature = "otel")]
    pub(crate) fn exporter(err: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self::new(TelemetryErrorKind::Exporter, err)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_are_labelled_with_their_stored_names() {
        assert_eq!(event_name(EventKind::CodeToToken), "code_to_token");
        assert_eq!(
            grant_event(GrantType::ClientCredentials),
            Some(EventKind::ClientLogin)
        );
    }
}
