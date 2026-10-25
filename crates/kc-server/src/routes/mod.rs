mod cookies;
pub(crate) mod cors;
mod csp;
pub(crate) mod domains;
mod locale;
pub(crate) mod login;
pub(crate) mod logout;
pub(crate) mod mail;
pub(crate) mod oidc;

use axum::extract::{FromRef, State};
use axum::routing::get;
use axum::{Json, Router};
use kc_crypto::JwkSet;
use serde::Serialize;

use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths;
use crate::state::AppState;

/// Liveness and readiness, for any router whose state contains the [`AppState`].
pub(crate) fn health<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    AppState: FromRef<S>,
{
    Router::new()
        .route(paths::HEALTH_LIVE, get(live))
        .route(paths::HEALTH_READY, get(ready))
}

const STORAGE_UNAVAILABLE: &str = "storage unavailable";

#[derive(Serialize)]
#[serde(rename_all = "UPPERCASE")]
enum Status {
    Up,
}

#[derive(Serialize)]
pub(crate) struct Health {
    status: Status,
}

const UP: Health = Health { status: Status::Up };

pub(crate) async fn live() -> Json<Health> {
    Json(UP)
}

pub(crate) async fn ready(State(state): State<AppState>) -> Result<Json<Health>, ApiError> {
    let unavailable = |_| ApiError::unavailable(STORAGE_UNAVAILABLE);
    let sys = state.store().begin_system().await.map_err(unavailable)?;
    sys.rollback().await.map_err(unavailable)?;
    Ok(Json(UP))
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
