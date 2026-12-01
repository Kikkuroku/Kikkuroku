//! What passes between a request and a component, and between its answer and the browser.

use axum::http::header::{
    ACCEPT_RANGES, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS, ACCESS_CONTROL_MAX_AGE, AGE, ALLOW,
    AUTHORIZATION, CACHE_CONTROL, CONNECTION, CONTENT_DISPOSITION, CONTENT_ENCODING,
    CONTENT_LANGUAGE, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE,
    ETAG, EXPIRES, LAST_MODIFIED, LOCATION, PRAGMA, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION,
    RETRY_AFTER, TE, TRAILER, TRANSFER_ENCODING, UPGRADE, VARY, WWW_AUTHENTICATE,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::components::{RouteFailure, RouteResponse};

const KEEP_ALIVE: &str = "keep-alive";
/// Answers of components run with no scripts, plugins or subresources, in an origin of their
/// own.
const SANDBOX: HeaderValue = HeaderValue::from_static("sandbox; default-src 'none'");
const NOSNIFF: HeaderValue = HeaderValue::from_static("nosniff");

/// What requests do not pass on to components: credentials, which they get as a subject, and
/// what concerns one connection.
const WITHHELD: [HeaderName; 10] = [
    AUTHORIZATION,
    COOKIE,
    CONNECTION,
    PROXY_AUTHENTICATE,
    PROXY_AUTHORIZATION,
    TE,
    TRAILER,
    TRANSFER_ENCODING,
    UPGRADE,
    CONTENT_LENGTH,
];

/// What answers of components may set besides `x-` headers other than [`PROXY_CONTROL`]: how the body reads and caches,
/// redirects, challenges, and CORS without credentials. Every other header is dropped, among
/// them those acting on the server's whole origin (cookies, HSTS, reporting, `Alt-Svc`,
/// `Clear-Site-Data`).
const ANSWERED: [HeaderName; 22] = [
    CONTENT_TYPE,
    CONTENT_LANGUAGE,
    CONTENT_DISPOSITION,
    CONTENT_ENCODING,
    CONTENT_RANGE,
    ACCEPT_RANGES,
    CACHE_CONTROL,
    EXPIRES,
    ETAG,
    LAST_MODIFIED,
    VARY,
    AGE,
    PRAGMA,
    LOCATION,
    WWW_AUTHENTICATE,
    RETRY_AFTER,
    ALLOW,
    ACCESS_CONTROL_ALLOW_ORIGIN,
    ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_HEADERS,
    ACCESS_CONTROL_EXPOSE_HEADERS,
    ACCESS_CONTROL_MAX_AGE,
];
const CUSTOM: &str = "x-";
/// `x-` headers a reverse proxy in front of the server acts on instead of passing them to the
/// browser: internal redirects, files of the proxy's host, its buffering and cache, and what
/// it tells about the client.
const PROXY_CONTROL: [&str; 6] = [
    "x-accel-",
    "x-sendfile",
    "x-lighttpd-",
    "x-litespeed-",
    "x-reproxy-",
    "x-forwarded-",
];

/// The request's headers a component sees.
pub(super) fn passed(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(name, _)| !WITHHELD.contains(name) && *name != KEEP_ALIVE)
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_owned(), value.to_owned()))
        })
        .collect()
}

/// The answer of a component as the browser gets it.
pub(super) fn served(response: RouteResponse) -> Result<Response, RouteFailure> {
    let status = StatusCode::from_u16(response.status)
        .map_err(|error| RouteFailure::Failed(error.to_string()))?;
    let invalid = |error: &dyn std::fmt::Display| RouteFailure::Failed(error.to_string());
    let headers = response
        .headers
        .iter()
        .map(|(name, value)| {
            Ok((
                HeaderName::try_from(name.as_str()).map_err(|error| invalid(&error))?,
                HeaderValue::try_from(value.as_str()).map_err(|error| invalid(&error))?,
            ))
        })
        .filter(|header| header.as_ref().map_or(true, |(name, _)| answerable(name)))
        .chain([
            Ok((CONTENT_SECURITY_POLICY, SANDBOX)),
            Ok((X_CONTENT_TYPE_OPTIONS, NOSNIFF)),
        ])
        .try_fold(HeaderMap::new(), |mut headers, header| {
            let (name, value) = header?;
            headers
                .try_append(name, value)
                .map_err(|error| invalid(&error))?;
            Ok::<_, RouteFailure>(headers)
        })?;
    Ok((status, headers, response.body).into_response())
}

fn answerable(name: &HeaderName) -> bool {
    ANSWERED.contains(name) || (custom(name.as_str()) && *name != X_CONTENT_TYPE_OPTIONS)
}

/// Whether `name`, in lower case as header names are, is an `x-` header meant for the browser.
fn custom(name: &str) -> bool {
    name.starts_with(CUSTOM) && !PROXY_CONTROL.iter().any(|prefix| name.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(headers: &[(&str, &str)]) -> RouteResponse {
        RouteResponse {
            status: 200,
            headers: headers
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
            body: Vec::new(),
        }
    }

    #[test]
    fn answers_set_no_header_acting_on_the_whole_origin() {
        let served = served(answer(&[
            ("content-type", "text/html"),
            ("location", "/elsewhere"),
            ("cache-control", "no-store"),
            ("access-control-allow-origin", "*"),
            ("x-request-id", "kept"),
            ("set-cookie", "KC_SESSION=taken"),
            ("strict-transport-security", "max-age=0"),
            (
                "nel",
                r#"{"report_to":"spy","max_age":86400,"success_fraction":1}"#,
            ),
            (
                "report-to",
                r#"{"group":"spy","endpoints":[{"url":"https://spy.example"}]}"#,
            ),
            ("reporting-endpoints", r#"spy="https://spy.example""#),
            ("clear-site-data", r#""cookies""#),
            ("alt-svc", r#"h3="spy.example:443""#),
            ("access-control-allow-credentials", "true"),
            ("content-security-policy", "default-src *"),
            ("x-content-type-options", "sniff"),
            ("content-length", "1"),
            ("connection", "close"),
        ]))
        .unwrap();
        let headers = served.headers();
        let names: Vec<&str> = headers.keys().map(HeaderName::as_str).collect();
        assert_eq!(
            names,
            [
                "content-type",
                "location",
                "cache-control",
                "access-control-allow-origin",
                "x-request-id",
                "content-security-policy",
                "x-content-type-options",
            ]
        );
        assert_eq!(headers.get_all(CONTENT_SECURITY_POLICY).iter().count(), 1);
        assert_eq!(headers[CONTENT_SECURITY_POLICY], SANDBOX);
        assert_eq!(headers[X_CONTENT_TYPE_OPTIONS], NOSNIFF);
    }

    #[test]
    fn answers_set_no_header_a_reverse_proxy_acts_on() {
        let served = served(answer(&[
            ("content-type", "text/plain"),
            ("X-Accel-Redirect", "/internal/metrics"),
            ("x-accel-buffering", "no"),
            ("x-accel-expires", "0"),
            ("X-Sendfile", "/etc/passwd"),
            ("x-sendfile-type", "X-Accel-Redirect"),
            ("x-lighttpd-send-file", "/etc/passwd"),
            ("x-litespeed-location", "/internal"),
            ("x-reproxy-url", "http://127.0.0.1:9000/"),
            ("x-forwarded-for", "127.0.0.1"),
            ("x-request-id", "kept"),
            ("x-accelerated", "kept"),
        ]))
        .unwrap();
        let names: Vec<&str> = served.headers().keys().map(HeaderName::as_str).collect();
        assert_eq!(
            names,
            [
                "content-type",
                "x-request-id",
                "x-accelerated",
                "content-security-policy",
                "x-content-type-options",
            ]
        );
    }

    #[test]
    fn answers_with_more_headers_than_a_map_holds_fail() {
        let names: Vec<String> = (0..40_000).map(|index| format!("x-many-{index}")).collect();
        let many: Vec<(&str, &str)> = names.iter().map(|name| (name.as_str(), "v")).collect();
        assert!(matches!(
            served(answer(&many)),
            Err(RouteFailure::Failed(_))
        ));
        assert!(matches!(
            served(answer(&[("bad name", "value")])),
            Err(RouteFailure::Failed(_))
        ));
    }
}
