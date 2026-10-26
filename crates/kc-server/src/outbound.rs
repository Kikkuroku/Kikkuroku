//! Outbound HTTP of the port adapters.

use std::time::Duration;

use reqwest::redirect::Policy;

pub(crate) const HTTPS: &str = "https";
const USER_AGENT: &str = concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION"));

/// `request` with the trace context of the current span, when spans are exported.
pub(crate) fn traced(request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    #[cfg(feature = "otel")]
    let request = request.headers(crate::telemetry::otel::trace_headers());
    request
}

/// A client that never follows redirects and gives up on a request after `timeout`.
pub(crate) fn client(timeout: Duration) -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(Policy::none())
        .timeout(timeout)
        .user_agent(USER_AGENT)
        .build()
}
