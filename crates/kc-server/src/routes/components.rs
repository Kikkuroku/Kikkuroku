use axum::Router;
use axum::extract::{FromRequestParts, Path, Request, State};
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
use axum::routing::any;
use kc_model::{ClientIdentifier, ProviderId, UserId, UserSessionId, Username};
use kc_oidc::endpoint::ActiveToken;
use serde::{Deserialize, Serialize};

use crate::components::{RouteFailure, RouteRequest, RouteResponse};
use crate::context::{RealmRequest, active_token};
use crate::error::ApiError;
use crate::paths::{EXTENSIONS, realm_route};
use crate::routes::oidc::bearer;
use crate::state::AppState;

const EXTENSION: &str = "/{extension}";
const REST: &str = "/{*rest}";
const ROOT: &str = "/";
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

/// What answers of components may set besides `x-` headers: how the body reads and caches,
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

#[derive(Debug, Deserialize)]
struct Target {
    extension: String,
    #[serde(default)]
    rest: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Subject<'a> {
    user_id: UserId,
    username: &'a Username,
    client_id: &'a ClientIdentifier,
    scope: &'a str,
    session_id: Option<UserSessionId>,
}

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route(&realm_route(&[EXTENSIONS, EXTENSION]), any(answer))
        .route(&realm_route(&[EXTENSIONS, EXTENSION, ROOT]), any(answer))
        .route(&realm_route(&[EXTENSIONS, EXTENSION, REST]), any(answer))
}

async fn answer(State(state): State<AppState>, request: Request) -> Response {
    answered(&state, request)
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

async fn answered(state: &AppState, request: Request) -> Result<Response, ApiError> {
    let (mut parts, body) = request.into_parts();
    let body = axum::body::to_bytes(body, state.config().components.http_max_bytes)
        .await
        .map_err(|_| ApiError::too_large())?;
    let Path(target) = Path::<Target>::from_request_parts(&mut parts, state)
        .await
        .map_err(|_| ApiError::not_found())?;
    let name: ProviderId = target
        .extension
        .parse()
        .map_err(|_| ApiError::not_found())?;
    let realm_request = RealmRequest::from_request_parts(&mut parts, state).await?;
    let subject = match bearer(&parts.headers) {
        Ok(token) => Some(subject_of(
            &active_token(state, &realm_request, token).await?,
        )?),
        Err(_) => None,
    };
    let realm = realm_request.realm().context();
    let handler = match state.extensions().component_routes(&name) {
        Some(handler) => Some(handler),
        None => state
            .realm_providers()
            .routes(realm_request.tx(), realm, &name)
            .await
            .map_err(|failure| failed(&name, &failure))?,
    };
    realm_request.rollback().await?;
    let handler = handler.ok_or_else(ApiError::not_found)?;
    let response = handler
        .handle(
            realm,
            RouteRequest {
                method: parts.method.to_string(),
                path: target
                    .rest
                    .map_or_else(|| ROOT.to_owned(), |rest| [ROOT, &rest].concat()),
                query: parts.uri.query().map(str::to_owned),
                headers: passed(&parts.headers),
                body: body.to_vec(),
                subject,
            },
        )
        .await
        .map_err(|failure| failed(&name, &failure))?;
    served(response).map_err(|failure| failed(&name, &failure))
}

fn subject_of(token: &ActiveToken) -> Result<serde_json::Value, ApiError> {
    serde_json::to_value(Subject {
        user_id: token.user.id,
        username: &token.user.username,
        client_id: &token.client.client_id,
        scope: &token.claims.scope,
        session_id: token.claims.sid,
    })
    .map_err(|_| ApiError::internal())
}

fn passed(headers: &HeaderMap) -> Vec<(String, String)> {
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

fn served(response: RouteResponse) -> Result<Response, RouteFailure> {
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
    ANSWERED.contains(name)
        || (name.as_str().starts_with(CUSTOM) && *name != X_CONTENT_TYPE_OPTIONS)
}

fn failed(name: &ProviderId, failure: &RouteFailure) -> ApiError {
    tracing::warn!(extension = %name, %failure, "an extension gave no answer");
    ApiError::extension_failed(match failure {
        RouteFailure::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
        RouteFailure::TimedOut(_) => StatusCode::GATEWAY_TIMEOUT,
        RouteFailure::Failed(_) => StatusCode::BAD_GATEWAY,
    })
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
