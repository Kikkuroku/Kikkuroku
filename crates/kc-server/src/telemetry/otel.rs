use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use opentelemetry::propagation::{Extractor, Injector, TextMapPropagator as _};
use opentelemetry::trace::{TraceContextExt as _, TraceId, TracerProvider as _};
use opentelemetry_otlp::{SpanExporter, WithExportConfig, WithTonicConfig};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::{Sampler, SdkTracer, SdkTracerProvider};
use tracing::Span;
use tracing::Subscriber;
use tracing_opentelemetry::{OpenTelemetryLayer, OpenTelemetrySpanExt as _};
use tracing_subscriber::registry::LookupSpan;
use url::Url;

use super::TelemetryError;
use super::collector_tls::collector_tls;
use super::trace::field;
use crate::outbound::HTTPS;

const SERVICE_NAME: &str = "keycloak-rs";
const TRACER: &str = env!("CARGO_PKG_NAME");
const SERVER_KIND: &str = "server";
const ERROR_STATUS: &str = "error";
const NAME_SEPARATOR: &str = " ";

/// Batches spans to the OTLP/gRPC collector at `endpoint`, sampling `ratio` of the traces no
/// sampled caller started. An `https` collector is reached over TLS, trusting the Mozilla root
/// store and the certificate authorities of `anchors`.
pub(super) fn provider(
    endpoint: &Url,
    ratio: f64,
    anchors: Option<&[u8]>,
) -> Result<SdkTracerProvider, TelemetryError> {
    let exporter = SpanExporter::builder()
        .with_tonic()
        .with_endpoint(endpoint.as_str());
    let exporter = if endpoint.scheme() == HTTPS {
        exporter.with_tls_config(collector_tls(anchors))
    } else {
        exporter
    };
    let exporter = exporter.build().map_err(TelemetryError::exporter)?;
    Ok(SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .with_sampler(Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(
            ratio,
        ))))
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

/// Continues the trace that the W3C `traceparent` and `tracestate` of `headers` name, if any.
pub(super) fn continue_trace(span: &Span, headers: &HeaderMap) {
    let context = TraceContextPropagator::new().extract(&Extracted(headers));
    if context.span().span_context().is_valid() {
        let _ = span.set_parent(context);
    }
}

/// The W3C trace context headers of the current span, for outgoing requests.
pub(crate) fn trace_headers() -> HeaderMap {
    let context = Span::current().context();
    let mut injected = Injected(HeaderMap::new());
    TraceContextPropagator::new().inject_context(&context, &mut injected);
    injected.0
}

struct Extracted<'a>(&'a HeaderMap);

impl Extractor for Extracted<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|value| value.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(HeaderName::as_str).collect()
    }
}

struct Injected(HeaderMap);

impl Injector for Injected {
    fn set(&mut self, key: &str, value: String) {
        if let (Ok(name), Ok(value)) = (HeaderName::try_from(key), HeaderValue::try_from(value)) {
            self.0.insert(name, value);
        }
    }
}

#[cfg(test)]
mod tests {
    use tracing_subscriber::layer::SubscriberExt;

    use super::*;

    const TRACE_PARENT: HeaderName = HeaderName::from_static("traceparent");
    const INCOMING: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";

    #[test]
    fn incoming_traces_continue_into_outgoing_requests() {
        let provider = SdkTracerProvider::builder().build();
        let subscriber = tracing_subscriber::registry().with(layer(&provider));
        tracing::subscriber::with_default(subscriber, || {
            let incoming =
                HeaderMap::from_iter([(TRACE_PARENT, HeaderValue::from_static(INCOMING))]);
            let span = tracing::info_span!("request");
            continue_trace(&span, &incoming);
            let trace_id = span.context().span().span_context().trace_id();
            assert_eq!(trace_id.to_string(), TRACE_ID);

            let outgoing = span.in_scope(trace_headers);
            let parent = outgoing[&TRACE_PARENT].to_str().unwrap();
            assert!(parent.contains(TRACE_ID), "{parent}");
            assert_ne!(parent, INCOMING, "the outgoing parent is this span");
        });
    }

    #[test]
    fn requests_without_a_trace_start_their_own() {
        let provider = SdkTracerProvider::builder().build();
        let subscriber = tracing_subscriber::registry().with(layer(&provider));
        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("request");
            continue_trace(&span, &HeaderMap::new());
            let trace_id = span.context().span().span_context().trace_id();
            assert_ne!(trace_id, TraceId::INVALID);
            assert_ne!(trace_id.to_string(), TRACE_ID);
        });
    }
}
