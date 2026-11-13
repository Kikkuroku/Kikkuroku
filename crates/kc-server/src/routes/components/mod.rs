mod headers;

use axum::Router;
use axum::extract::{FromRequestParts, Path, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodFilter, on};
use kc_model::{ClientIdentifier, ProviderId, UserId, UserSessionId, Username};
use kc_oidc::endpoint::ActiveToken;
use serde::{Deserialize, Serialize};

use crate::components::{RouteFailure, RouteRequest};
use crate::context::{RealmRequest, active_token};
use crate::error::ApiError;
use crate::paths::{EXTENSIONS, realm_route};
use crate::routes::oidc::bearer;
use crate::state::AppState;

use self::headers::{passed, served};

const EXTENSION: &str = "/{extension}";
const REST: &str = "/{*rest}";
const ROOT: &str = "/";
/// The methods components answer; `TRACE` and `CONNECT` are refused (405).
const ANSWERED: MethodFilter = MethodFilter::GET
    .or(MethodFilter::HEAD)
    .or(MethodFilter::POST)
    .or(MethodFilter::PUT)
    .or(MethodFilter::PATCH)
    .or(MethodFilter::DELETE)
    .or(MethodFilter::OPTIONS);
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
        .route(&realm_route(&[EXTENSIONS, EXTENSION]), on(ANSWERED, answer))
        .route(
            &realm_route(&[EXTENSIONS, EXTENSION, ROOT]),
            on(ANSWERED, answer),
        )
        .route(
            &realm_route(&[EXTENSIONS, EXTENSION, REST]),
            on(ANSWERED, answer),
        )
}

async fn answer(State(state): State<AppState>, request: Request) -> Response {
    answered(&state, request)
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

/// The component's answer to `request`. The body is read only once the realm, the bearer and
/// the component are known, and at most `components.request_max_bytes` of it, so requests to
/// no component cost no memory.
async fn answered(state: &AppState, request: Request) -> Result<Response, ApiError> {
    let (mut parts, body) = request.into_parts();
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
    let body = axum::body::to_bytes(body, state.config().components.request_max_bytes.get())
        .await
        .map_err(|_| ApiError::too_large())?;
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

fn failed(name: &ProviderId, failure: &RouteFailure) -> ApiError {
    tracing::warn!(extension = %name, %failure, "an extension gave no answer");
    ApiError::extension_failed(match failure {
        RouteFailure::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
        RouteFailure::TimedOut(_) => StatusCode::GATEWAY_TIMEOUT,
        RouteFailure::Failed(_) => StatusCode::BAD_GATEWAY,
    })
}
