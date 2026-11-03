pub(crate) mod broker_saml;
pub(crate) mod ciba;
mod components;

pub(crate) use self::components::routes as component_routes;
mod cookies;
pub(crate) mod cors;
mod csp;
pub(crate) mod domains;
mod locale;
pub(crate) mod login;
pub(crate) mod logout;
pub(crate) mod mail;
pub(crate) mod oidc;
pub(crate) mod registration;
pub(crate) mod saml;

use axum::extract::{FromRef, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use kc_crypto::JwkSet;

use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::health::{HealthReport, Status};
use crate::paths;
use crate::state::AppState;

/// Liveness, startup and readiness, for any router whose state contains the [`AppState`].
pub(crate) fn health<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    AppState: FromRef<S>,
{
    Router::new()
        .route(paths::HEALTH, get(ready))
        .route(paths::HEALTH_LIVE, get(up))
        .route(paths::HEALTH_STARTED, get(up))
        .route(paths::HEALTH_READY, get(ready))
}

/// Answering at all means the instance lives and started: it serves only once started.
pub(crate) async fn up() -> Json<HealthReport> {
    Json(HealthReport::UP)
}

/// Every readiness check; `503` unless all pass.
pub(crate) async fn ready(State(state): State<AppState>) -> (StatusCode, Json<HealthReport>) {
    let report = state.readiness().report().await;
    let status = match report.status {
        Status::Up => StatusCode::OK,
        Status::Down => StatusCode::SERVICE_UNAVAILABLE,
    };
    (status, Json(report))
}

/// The realm's public signing keys (JWKS).
pub(crate) async fn certs(
    State(state): State<AppState>,
    request: RealmRequest,
) -> Result<Json<JwkSet>, ApiError> {
    let keys = state
        .oidc()
        .keys
        .key_ring(request.tx.as_ref(), request.realm.context())
        .await?;
    Ok(Json(keys.jwks()))
}
