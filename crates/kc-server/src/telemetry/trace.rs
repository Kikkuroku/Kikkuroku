use std::time::Duration;

#[cfg(feature = "otel")]
use std::net::SocketAddr;

#[cfg(feature = "otel")]
use axum::extract::ConnectInfo;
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
use crate::config::{LogConfig, LogFormat, ProxyConfig, TelemetryConfig};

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

/// The span of one request, carrying its route template. It continues the trace its W3C
/// trace context names only when the request comes from one of `proxies`: any other caller
/// would choose the trace id, pass the sampling ratio and have its `tracestate` sent on.
pub(crate) fn request_span(proxies: &ProxyConfig, request: &Request) -> Span {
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
    if from_trusted_proxy(proxies, request) {
        otel::continue_trace(&span, request.headers());
    }
    #[cfg(not(feature = "otel"))]
    let _ = proxies;
    #[cfg(feature = "otel")]
    otel::name(&span, request.method(), route);
    #[cfg(feature = "otel")]
    otel::trace_id(&span);
    span
}

#[cfg(feature = "otel")]
fn from_trusted_proxy(proxies: &ProxyConfig, request: &Request) -> bool {
    request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .is_some_and(|ConnectInfo(peer)| proxies.trusts(peer.ip()))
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

#[cfg(test)]
#[cfg(feature = "otel")]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use axum::body::Body;
    use axum::http::HeaderMap;
    use opentelemetry::trace::TraceContextExt as _;
    use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider};
    use tracing_opentelemetry::OpenTelemetrySpanExt as _;

    use super::*;

    const TRACE_PARENT: &str = "traceparent";
    const TRACE_STATE: &str = "tracestate";
    const INCOMING: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
    const VENDOR_STATE: &str = "vendor=value";
    const PROXY: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    const PORT: u16 = 50_000;

    fn proxies() -> ProxyConfig {
        ProxyConfig {
            trusted: ["10.0.0.0/8".parse().unwrap()].into(),
            ..ProxyConfig::default()
        }
    }

    /// What a request from `peer` naming a sampled trace is traced as: its trace id, whether
    /// it is sampled when the server samples nothing itself, and the trace context of the
    /// requests the server makes while answering it.
    fn traced(peer: IpAddr) -> (String, bool, HeaderMap) {
        let provider = SdkTracerProvider::builder()
            .with_sampler(Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(
                0.0,
            ))))
            .build();
        let subscriber = tracing_subscriber::registry().with(otel::layer(&provider));
        tracing::subscriber::with_default(subscriber, || {
            let mut request = Request::get("/")
                .header(TRACE_PARENT, INCOMING)
                .header(TRACE_STATE, VENDOR_STATE)
                .body(Body::empty())
                .unwrap();
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::new(peer, PORT)));
            let span = request_span(&proxies(), &request);
            let context = span.context();
            let traced = context.span().span_context().clone();
            (
                traced.trace_id().to_string(),
                traced.is_sampled(),
                span.in_scope(otel::trace_headers),
            )
        })
    }

    #[test]
    fn a_client_s_trace_context_is_not_adopted() {
        let (trace_id, sampled, outgoing) = traced(CLIENT);
        assert_ne!(trace_id, TRACE_ID);
        assert!(
            !sampled,
            "the client's flag does not pass the sampling ratio"
        );
        assert!(
            outgoing
                .get(TRACE_STATE)
                .is_none_or(axum::http::HeaderValue::is_empty),
            "{outgoing:?}"
        );
    }

    #[test]
    fn a_trusted_proxy_s_trace_is_continued() {
        let (trace_id, sampled, outgoing) = traced(PROXY);
        assert_eq!(trace_id, TRACE_ID);
        assert!(sampled);
        assert_eq!(outgoing[TRACE_STATE], VENDOR_STATE);
    }
}
