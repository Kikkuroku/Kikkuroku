use axum::http::{Method, StatusCode};
use opentelemetry::trace::{TraceContextExt as _, TraceId, TracerProvider as _};
use opentelemetry_otlp::{SpanExporter, WithExportConfig};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::trace::{SdkTracer, SdkTracerProvider};
use tracing::Span;
use tracing::Subscriber;
use tracing_opentelemetry::{OpenTelemetryLayer, OpenTelemetrySpanExt as _};
use tracing_subscriber::registry::LookupSpan;
use url::Url;

use super::TelemetryError;
use super::trace::field;

const SERVICE_NAME: &str = "keycloak-rs";
const TRACER: &str = env!("CARGO_PKG_NAME");
const SERVER_KIND: &str = "server";
const ERROR_STATUS: &str = "error";
const NAME_SEPARATOR: &str = " ";

/// Batches spans to the OTLP/gRPC collector at `endpoint`.
pub(super) fn provider(endpoint: &Url) -> Result<SdkTracerProvider, TelemetryError> {
    let exporter = SpanExporter::builder()
        .with_tonic()
        .with_endpoint(endpoint.as_str())
        .build()
        .map_err(TelemetryError::exporter)?;
    Ok(SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .with_resource(Resource::builder().with_service_name(SERVICE_NAME).build())
        .build())
}

pub(super) fn layer<S>(provider: &SdkTracerProvider) -> OpenTelemetryLayer<S, SdkTracer>
where
    S: Subscriber + for<'span> LookupSpan<'span>,
{
    tracing_opentelemetry::layer().with_tracer(provider.tracer(TRACER))
}

/// Flushes buffered spans; the SDK blocks while doing so.
pub(super) async fn shutdown(provider: Option<SdkTracerProvider>) -> Result<(), TelemetryError> {
    match provider {
        Some(provider) => tokio::task::spawn_blocking(move || provider.shutdown())
            .await
            .map_err(TelemetryError::exporter)?
            .map_err(TelemetryError::exporter),
        None => Ok(()),
    }
}

/// Names the span `{method} {route}` and marks it as a server span.
pub(super) fn name(span: &Span, method: &Method, route: &str) {
    span.record(
        field::OTEL_NAME,
        [method.as_str(), NAME_SEPARATOR, route].concat(),
    );
    span.record(field::OTEL_KIND, SERVER_KIND);
}

pub(super) fn status(span: &Span, status: StatusCode) {
    if status.is_server_error() {
        span.record(field::OTEL_STATUS, ERROR_STATUS);
    }
}

/// Records the span's trace id, once the exporting layer gave it one.
pub(super) fn trace_id(span: &Span) {
    let id = span.context().span().span_context().trace_id();
    if id != TraceId::INVALID {
        span.record(field::TRACE_ID, id.to_string());
    }
}
