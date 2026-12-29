//! Metrics, request tracing and the hooks handlers call to count domain events. Metric labels
//! have bounded values: never tenant, realm, client or user identifiers.

#[cfg(feature = "otel")]
mod collector_tls;
#[cfg(feature = "wasm")]
mod components;
mod events;
pub(crate) mod http;
mod names;
#[cfg(feature = "otel")]
pub(crate) mod otel;
pub(crate) mod passwords;
mod plain;
mod prometheus;
mod refusals;
pub(crate) mod request_id;
mod storage;
mod trace;

use std::error::Error;
use std::fmt;
use std::time::Duration;

use kc_model::{AdminEvent, EventKind, GrantType, ProviderId, RealmId, TenantId};
use metrics::Label;
use serde::Serialize;
use serde_json::Value;

#[cfg(feature = "wasm")]
pub(crate) use self::components::{ComponentCall, component_call};
pub(crate) use self::events::EventCounter;
use self::names::{label, metric, value};
pub use self::prometheus::{CacheStatistics, Metrics, PoolStatistics};
pub(crate) use self::refusals::log_refusals;
pub use self::storage::StorageMetrics;
pub use self::trace::{Tracing, init_tracing};
pub(crate) use self::trace::{record_realm, record_response, request_span};
use crate::config::TelemetryConfig;
use crate::limits::RequestClass;

/// The tenant and realm event counters are labelled with, when the server opts in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RealmLabels {
    tenant: TenantId,
    realm: RealmId,
}

impl RealmLabels {
    /// The labels of `tenant` and `realm`, if `config` asks for them.
    pub(crate) fn of(config: &TelemetryConfig, tenant: TenantId, realm: RealmId) -> Option<Self> {
        config.realm_labels.then_some(Self { tenant, realm })
    }

    fn labels(self) -> [Label; 2] {
        [
            Label::new(label::TENANT, self.tenant.to_string()),
            Label::new(label::REALM, self.realm.to_string()),
        ]
    }
}

/// Records a token endpoint call: an issued token on success, and a login event when the grant
/// has one. `error` is the error code of a failed call.
pub(crate) fn token_request(
    grant: Option<GrantType>,
    error: Option<&str>,
    realm: Option<RealmLabels>,
) {
    if let (Some(grant), None) = (grant, error) {
        metrics::counter!(metric::TOKENS_ISSUED, label::GRANT_TYPE => grant.as_str()).increment(1);
    }
    grant
        .and_then(grant_event)
        .into_iter()
        .for_each(|kind| login_event(kind, error, realm));
}

/// Counts a login event of `kind`; `error` is the error code of a failed call.
pub(crate) fn login_event(kind: EventKind, error: Option<&str>, realm: Option<RealmLabels>) {
    let labels: Vec<Label> = [
        Label::new(label::EVENT, serialized_name(kind)),
        Label::new(label::ERROR, error.unwrap_or(value::NO_ERROR).to_owned()),
    ]
    .into_iter()
    .chain(realm.into_iter().flat_map(RealmLabels::labels))
    .collect();
    metrics::counter!(metric::LOGIN_EVENTS, labels).increment(1);
}

/// Counts an admin event: its operation, resource and error.
pub(crate) fn admin_event(event: &AdminEvent, realm: Option<RealmLabels>) {
    let labels: Vec<Label> = [
        Label::new(label::OPERATION, serialized_name(event.operation)),
        Label::new(label::RESOURCE, serialized_name(event.resource)),
        Label::new(
            label::ERROR,
            event
                .error
                .clone()
                .unwrap_or_else(|| value::NO_ERROR.to_owned()),
        ),
    ]
    .into_iter()
    .chain(realm.into_iter().flat_map(RealmLabels::labels))
    .collect();
    metrics::counter!(metric::ADMIN_EVENTS, labels).increment(1);
}

pub(crate) fn purge_succeeded(removed: u64, took: Duration) {
    metrics::counter!(metric::PURGE_RUNS, label::OUTCOME => value::SUCCESS).increment(1);
    metrics::counter!(metric::PURGE_REMOVED).increment(removed);
    metrics::histogram!(metric::PURGE_DURATION).record(took);
}

/// A round that could not purge every tenant; `removed` is what it removed all the same.
pub(crate) fn purge_failed(removed: u64, took: Duration) {
    metrics::counter!(metric::PURGE_RUNS, label::OUTCOME => value::FAILURE).increment(1);
    metrics::counter!(metric::PURGE_REMOVED).increment(removed);
    metrics::histogram!(metric::PURGE_DURATION).record(took);
}

/// What the event outbox job did with an event it took for a sink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeliveryOutcome {
    Delivered,
    /// It failed and waits for its next attempt.
    Retried,
    /// It failed for good or too often and was removed.
    GivenUp,
}

pub(crate) fn event_delivery(sink: &ProviderId, outcome: DeliveryOutcome) {
    let outcome = match outcome {
        DeliveryOutcome::Delivered => value::delivery::DELIVERED,
        DeliveryOutcome::Retried => value::delivery::RETRIED,
        DeliveryOutcome::GivenUp => value::delivery::GIVEN_UP,
    };
    metrics::counter!(
        metric::EVENT_DELIVERIES,
        label::SINK => sink.to_string(),
        label::OUTCOME => outcome,
    )
    .increment(1);
}

/// How long the oldest queued event has waited for its sink.
pub(crate) fn event_outbox_lag(lag: Duration) {
    metrics::gauge!(metric::EVENT_OUTBOX_LAG).set(lag);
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

pub(crate) fn request_limited(class: RequestClass) {
    let class = match class {
        RequestClass::Realm => value::request_class::REALM,
        RequestClass::Admin => value::request_class::ADMIN,
    };
    metrics::counter!(metric::REQUESTS_LIMITED, label::CLASS => class).increment(1);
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
        GrantType::JwtBearer => Some(EventKind::JwtAuthorizationGrant),
        GrantType::UmaTicket => Some(EventKind::PermissionToken),
        GrantType::DeviceCode | GrantType::Ciba => None,
    }
}

/// The stored (serialized) name of `value`, an event kind, operation or resource.
fn serialized_name(value: impl Serialize) -> String {
    match serde_json::to_value(value) {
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
    use kc_model::{AdminActor, AdminOperation, AdminResource, EventId};
    use metrics_exporter_prometheus::PrometheusBuilder;

    use super::*;

    #[test]
    fn events_are_labelled_with_their_stored_names() {
        assert_eq!(serialized_name(EventKind::CodeToToken), "code_to_token");
        assert_eq!(
            grant_event(GrantType::ClientCredentials),
            Some(EventKind::ClientLogin)
        );
    }

    #[test]
    fn event_counters_carry_realm_labels_only_when_asked() {
        let (tenant, realm) = (TenantId::generate(), RealmId::generate());
        let opted_in = TelemetryConfig {
            realm_labels: true,
            ..TelemetryConfig::default()
        };
        assert_eq!(
            RealmLabels::of(&TelemetryConfig::default(), tenant, realm),
            None
        );
        let labels = RealmLabels::of(&opted_in, tenant, realm);
        let event = AdminEvent {
            id: EventId::generate(),
            tenant_id: tenant,
            realm_id: realm,
            time: kc_model::Timestamp::now(),
            operation: AdminOperation::Delete,
            resource: AdminResource::User,
            resource_path: String::new(),
            representation: None,
            actor: AdminActor {
                realm_id: realm,
                client_id: None,
                user_id: None,
                ip_address: None,
            },
            error: None,
        };
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        metrics::with_local_recorder(&recorder, || {
            admin_event(&event, labels);
            login_event(EventKind::Login, Some(INVALID_CREDENTIALS), None);
        });
        let rendered = handle.render();
        let admin = rendered
            .lines()
            .find(|line| line.starts_with(metric::ADMIN_EVENTS) && !line.starts_with('#'))
            .unwrap();
        for part in [
            r#"operation="delete""#,
            r#"resource="user""#,
            &format!(r#"realm_id="{realm}""#),
        ] {
            assert!(admin.contains(part), "{admin}");
        }
        let login = rendered
            .lines()
            .find(|line| line.starts_with(metric::LOGIN_EVENTS) && !line.starts_with('#'))
            .unwrap();
        assert!(
            login.contains(INVALID_CREDENTIALS) && !login.contains(label::REALM),
            "{login}"
        );
    }

    const INVALID_CREDENTIALS: &str = "invalid_user_credentials";
}
