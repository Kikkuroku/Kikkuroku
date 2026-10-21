use std::time::Instant;

use axum::extract::{MatchedPath, Request};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use metrics::{Label, SharedString};

use super::names::{label, metric, value};

static STANDARD_METHODS: [Method; 9] = [
    Method::GET,
    Method::HEAD,
    Method::POST,
    Method::PUT,
    Method::DELETE,
    Method::CONNECT,
    Method::OPTIONS,
    Method::TRACE,
    Method::PATCH,
];

type StatusClass = (fn(&StatusCode) -> bool, &'static str);

const STATUS_CLASSES: [StatusClass; 5] = [
    (StatusCode::is_informational, value::status::INFORMATIONAL),
    (StatusCode::is_success, value::status::SUCCESS),
    (StatusCode::is_redirection, value::status::REDIRECTION),
    (StatusCode::is_client_error, value::status::CLIENT_ERROR),
    (StatusCode::is_server_error, value::status::SERVER_ERROR),
];

/// Counts requests and records their latency by method, route template and status class.
pub(crate) async fn track(request: Request, next: Next) -> Response {
    let method = method_label(request.method());
    let route = route_label(request.extensions().get::<MatchedPath>());
    let started = Instant::now();
    let response = next.run(request).await;
    let labels = vec![
        Label::new(label::METHOD, method),
        Label::new(label::ROUTE, route),
        Label::new(label::STATUS, status_label(response.status())),
    ];
    metrics::histogram!(metric::HTTP_REQUEST_DURATION, labels.clone()).record(started.elapsed());
    metrics::counter!(metric::HTTP_REQUESTS, labels).increment(1);
    response
}

/// Standard methods by name, any other as one value.
pub(crate) fn method_label(method: &Method) -> &'static str {
    STANDARD_METHODS
        .iter()
        .find(|standard| *standard == method)
        .map_or(value::OTHER_METHOD, Method::as_str)
}

/// The route template, never the requested path.
pub(crate) fn route_label(matched: Option<&MatchedPath>) -> SharedString {
    matched.map_or(SharedString::const_str(value::UNMATCHED_ROUTE), |path| {
        SharedString::from(path.as_str().to_owned())
    })
}

pub(crate) fn status_label(status: StatusCode) -> &'static str {
    STATUS_CLASSES
        .iter()
        .find(|(is, _)| is(&status))
        .map_or(value::status::OTHER, |(_, class)| class)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn methods_outside_the_standard_set_share_one_label() {
        assert_eq!(method_label(&Method::POST), "POST");
        assert_eq!(
            method_label(&Method::from_bytes(b"PROPFIND").unwrap()),
            "_OTHER"
        );
    }

    #[test]
    fn statuses_are_reduced_to_their_class() {
        assert_eq!(status_label(StatusCode::OK), "2xx");
        assert_eq!(status_label(StatusCode::FOUND), "3xx");
        assert_eq!(status_label(StatusCode::NOT_FOUND), "4xx");
        assert_eq!(status_label(StatusCode::SERVICE_UNAVAILABLE), "5xx");
        assert_eq!(status_label(StatusCode::CONTINUE), "1xx");
    }

    #[test]
    fn unmatched_requests_share_one_route() {
        assert_eq!(&*route_label(None), "unmatched");
    }
}
