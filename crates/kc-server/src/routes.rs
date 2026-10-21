use axum::Json;
use axum::extract::State;
use kc_crypto::{JwkSet, KeyRing};
use serde_json::{Value, json};

use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::state::AppState;

pub(crate) async fn live() -> Json<Value> {
    Json(json!({ "status": "UP" }))
}

pub(crate) async fn ready(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let sys = state
        .store()
        .begin_system()
        .await
        .map_err(|_| ApiError::unavailable("storage unavailable"))?;
    sys.rollback()
        .await
        .map_err(|_| ApiError::unavailable("storage unavailable"))?;
    Ok(Json(json!({ "status": "UP" })))
}

/// The realm's public signing keys (JWKS).
pub(crate) async fn certs(request: RealmRequest) -> Result<Json<JwkSet>, ApiError> {
    let keys = request.tx.keys().list(request.realm.context()).await?;
    Ok(Json(KeyRing::load(&keys)?.jwks()))
}
