use std::collections::BTreeSet;

use axum::http::header::{
    ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_MAX_AGE, ORIGIN, VARY,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

mod value {
    pub(super) const METHODS: &str = "GET, POST, OPTIONS";
    pub(super) const HEADERS: &str = "Authorization, Content-Type, DPoP";
    pub(super) const MAX_AGE: &str = "3600";
    pub(super) const TRUE: &str = "true";
    pub(super) const ORIGIN: &str = "Origin";
}

/// CORS headers granting the request's origin when `allowed` lists it; no wildcards.
pub(crate) fn grant(
    headers: &HeaderMap,
    allowed: &BTreeSet<String>,
) -> Vec<(HeaderName, HeaderValue)> {
    headers
        .get(ORIGIN)
        .filter(|origin| origin.to_str().is_ok_and(|origin| allowed.contains(origin)))
        .map(|origin| {
            vec![
                (ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone()),
                (
                    ACCESS_CONTROL_ALLOW_CREDENTIALS,
                    const { HeaderValue::from_static(value::TRUE) },
                ),
                (VARY, const { HeaderValue::from_static(value::ORIGIN) }),
            ]
        })
        .unwrap_or_default()
}

/// Answers preflight requests; the actual request is checked against the client's origins.
pub(crate) async fn preflight(headers: HeaderMap) -> Response {
    let granted = headers.get(ORIGIN).map(|origin| {
        [
            (ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone()),
            (
                ACCESS_CONTROL_ALLOW_METHODS,
                const { HeaderValue::from_static(value::METHODS) },
            ),
            (
                ACCESS_CONTROL_ALLOW_HEADERS,
                const { HeaderValue::from_static(value::HEADERS) },
            ),
            (
                ACCESS_CONTROL_MAX_AGE,
                const { HeaderValue::from_static(value::MAX_AGE) },
            ),
            (VARY, const { HeaderValue::from_static(value::ORIGIN) }),
        ]
    });
    with_headers(
        StatusCode::NO_CONTENT.into_response(),
        granted.into_iter().flatten(),
    )
}

/// `response` with `headers` appended.
pub(crate) fn with_headers(
    mut response: Response,
    headers: impl IntoIterator<Item = (HeaderName, HeaderValue)>,
) -> Response {
    response.headers_mut().extend(headers);
    response
}
