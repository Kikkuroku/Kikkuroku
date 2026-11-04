use axum::Router;
use axum::extract::{FromRequestParts, Path, Request, State};
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_CREDENTIALS, AUTHORIZATION, CONNECTION, CONTENT_LENGTH,
    CONTENT_SECURITY_POLICY, CONTENT_SECURITY_POLICY_REPORT_ONLY, COOKIE, PROXY_AUTHENTICATE,
    PROXY_AUTHORIZATION, SET_COOKIE, STRICT_TRANSPORT_SECURITY, TE, TRAILER, TRANSFER_ENCODING,
    UPGRADE, X_CONTENT_TYPE_OPTIONS,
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

/// What answers of components may not set: cookies, the server's security headers, and what
/// concerns one connection.
const REFUSED: [HeaderName; 12] = [
    SET_COOKIE,
    CONTENT_SECURITY_POLICY,
    CONTENT_SECURITY_POLICY_REPORT_ONLY,
    X_CONTENT_TYPE_OPTIONS,
    STRICT_TRANSPORT_SECURITY,
    ACCESS_CONTROL_ALLOW_CREDENTIALS,
    CONNECTION,
    TRANSFER_ENCODING,
    UPGRADE,
    TRAILER,
    TE,
    CONTENT_LENGTH,
];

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
        .filter(|header| {
            header.as_ref().map_or(true, |(name, _)| {
                !REFUSED.contains(name) && *name != KEEP_ALIVE
            })
        })
        .chain([
            Ok((CONTENT_SECURITY_POLICY, SANDBOX)),
            Ok((X_CONTENT_TYPE_OPTIONS, NOSNIFF)),
        ])
        .collect::<Result<HeaderMap, RouteFailure>>()?;
    Ok((status, headers, response.body).into_response())
}

fn failed(name: &ProviderId, failure: &RouteFailure) -> ApiError {
    tracing::warn!(extension = %name, %failure, "an extension gave no answer");
    ApiError::extension_failed(match failure {
        RouteFailure::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
        RouteFailure::TimedOut(_) => StatusCode::GATEWAY_TIMEOUT,
        RouteFailure::Failed(_) => StatusCode::BAD_GATEWAY,
    })
}
