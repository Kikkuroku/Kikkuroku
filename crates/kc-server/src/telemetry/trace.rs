use std::time::Duration;

use axum::extract::{MatchedPath, Request};
use axum::response::Response;
use kc_core::security_log;
use kc_model::{RealmName, TenantName};
use tracing::Span;
use tracing::field::Empty;
use tracing_appender::non_blocking::NonBlocking;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::{Layer, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;

use super::TelemetryError;
use super::names::value;
#[cfg(feature = "otel")]
use super::otel;
use super::plain::EscapedFields;
use super::request_id::RequestId;
use crate::config::{LogConfig, LogFormat, TelemetryConfig};

const REQUEST_SPAN: &str = "request";

/// Fields of the request span.
pub(crate) mod field {
    pub(crate) const METHOD: &str = "method";
    pub(crate) const ROUTE: &str = "route";
    pub(crate) const STATUS: &str = "status";
    pub(crate) const LATENCY_MS: &str = "latency_ms";
    pub(crate) const TENANT: &str = "tenant";
    pub(crate) const REALM: &str = "realm";
    pub(crate) const REQUEST_ID: &str = "request_id";
    /// The OpenTelemetry trace id; recorded only when spans are exported.
    pub(crate) const TRACE_ID: &str = "trace_id";
    /// Read by `tracing-opentelemetry`; recorded only when spans are exported.
    pub(crate) const OTEL_NAME: &str = "otel.name";
    pub(crate) const OTEL_KIND: &str = "otel.kind";
    pub(crate) const OTEL_STATUS: &str = "otel.status_code";
}

/// The span of one request, carrying its route template.
pub(crate) fn request_span(request: &Request) -> Span {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or(value::UNMATCHED_ROUTE, MatchedPath::as_str);
    let span = tracing::info_span!(
        REQUEST_SPAN,
        { field::METHOD } = %request.method(),
        { field::ROUTE } = route,
        { field::STATUS } = Empty,
        { field::LATENCY_MS } = Empty,
        { field::TENANT } = Empty,
        { field::REALM } = Empty,
        { security_log::ACTOR } = Empty,
        { field::REQUEST_ID } = request.extensions().get::<RequestId>().map(RequestId::as_str),
        { field::TRACE_ID } = Empty,
        { field::OTEL_NAME } = Empty,
        { field::OTEL_KIND } = Empty,
        { field::OTEL_STATUS } = Empty,
    );
    #[cfg(feature = "otel")]
    otel::continue_trace(&span, request.headers());
    #[cfg(feature = "otel")]
    otel::name(&span, request.method(), route);
    #[cfg(feature = "otel")]
    otel::trace_id(&span);
    span
}

pub(crate) fn record_response(response: &Response, latency: Duration, span: &Span) {
    span.record(field::STATUS, i64::from(response.status().as_u16()));
    span.record(
        field::LATENCY_MS,
        i64::try_from(latency.as_millis()).unwrap_or(i64::MAX),
    );
    #[cfg(feature = "otel")]
    otel::status(span, response.status());
    tracing::debug!(parent: span, "request finished");
}

/// Adds the resolved tenant and realm to the current request span.
pub(crate) fn record_realm(tenant: &TenantName, realm: &RealmName) {
    let span = Span::current();
    span.record(field::TENANT, tenant.as_str());
    span.record(field::REALM, realm.as_str());
}

/// Installs the global `tracing` subscriber: logs to `writer` and, with the `otel` feature and
/// `telemetry.otlp_endpoint` set, spans to an OTLP collector, trusting the certificate
/// authorities of `anchors` (PEM) besides the Mozilla root store. Runs inside the tokio runtime.
pub fn init_tracing(
    log: &LogConfig,
    telemetry: &TelemetryConfig,
    anchors: Option<&[u8]>,
    writer: NonBlocking,
) -> Result<Tracing, TelemetryError> {
    let logs = tracing_subscriber::fmt::layer().with_writer(writer);
    let logs = match log.format {
        LogFormat::Plain => logs.fmt_fields(EscapedFields::default()).boxed(),
        LogFormat::Json => logs.json().boxed(),
    };
    let subscriber = tracing_subscriber::registry()
        .with(EnvFilter::new(&log.filter))
        .with(logs);
    #[cfg(feature = "otel")]
    let provider = telemetry
        .otlp_endpoint
        .as_ref()
        .map(|endpoint| otel::provider(endpoint, telemetry.sample_ratio.get(), anchors))
        .transpose()?;
    #[cfg(feature = "otel")]
    let subscriber = subscriber.with(provider.as_ref().map(otel::layer));
    subscriber.try_init().map_err(TelemetryError::subscriber)?;
    #[cfg(not(feature = "otel"))]
    if telemetry.otlp_endpoint.is_some() || anchors.is_some() {
        tracing::warn!("telemetry.otlp_endpoint ignored: built without the `otel` feature");
    }
    Ok(Tracing {
        #[cfg(feature = "otel")]
        provider,
    })
}

/// The installed subscriber's span export; [`Tracing::shutdown`] flushes it.
#[derive(Debug)]
pub struct Tracing {
    #[cfg(feature = "otel")]
    provider: Option<opentelemetry_sdk::trace::SdkTracerProvider>,
}

impl Tracing {
    #[cfg(feature = "otel")]
    pub async fn shutdown(self) -> Result<(), TelemetryError> {
        otel::shutdown(self.provider).await
    }

    #[cfg(not(feature = "otel"))]
    pub fn shutdown(self) -> impl Future<Output = Result<(), TelemetryError>> {
        std::future::ready(Ok(()))
    }
}
