use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::Response;
use kc_core::security_log::{self, Refusal, kind};
use kc_model::ClientAddress;

/// Answers the security log records.
const REFUSALS: [StatusCode; 3] = [
    StatusCode::UNAUTHORIZED,
    StatusCode::FORBIDDEN,
    StatusCode::TOO_MANY_REQUESTS,
];

/// Logs refused requests as security events: the status, the path without its query, the
/// client's address and the reason the answer gives. The span adds the rest.
pub(crate) async fn log_refusals(request: Request, next: Next) -> Response {
    let path = request.uri().path().to_owned();
    let client = request
        .extensions()
        .get::<ClientAddress>()
        .copied()
        .and_then(ClientAddress::ip);
    let response = next.run(request).await;
    if REFUSALS.contains(&response.status()) {
        let reason = response.extensions().get::<Refusal>().map(Refusal::reason);
        tracing::info!(
            target: security_log::TARGET,
            kind = kind::REFUSED,
            status = response.status().as_u16(),
            path,
            client = client.map(tracing::field::display),
            reason,
            "request refused",
        );
    }
    response
}
