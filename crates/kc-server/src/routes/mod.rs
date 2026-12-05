pub(crate) mod bodies;
pub(crate) mod broker_saml;
pub(crate) mod ciba;
mod components;

pub(crate) use self::components::routes as component_routes;
mod brand;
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
pub(crate) mod resources;
pub(crate) mod saml;
pub(crate) mod saml_message;
pub(crate) mod tenant_host;

use axum::extract::{FromRef, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use kc_crypto::JwkSet;

use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::health::{self, HealthReport, Reasons, Status};
use crate::paths;
use crate::state::AppState;

/// Liveness, startup and readiness, for any router whose state contains the [`AppState`].
pub(crate) fn health<S>(reasons: Reasons) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    AppState: FromRef<S>,
{
    Router::new()
        .route(
            paths::HEALTH,
            get(move |State(state): State<AppState>| async move { ready(&state, reasons) }),
        )
        .route(
            paths::HEALTH_LIVE,
            get(move |State(state): State<AppState>| async move { live(&state, reasons) }),
        )
        .route(paths::HEALTH_STARTED, get(started))
        .route(
            paths::HEALTH_READY,
            get(move |State(state): State<AppState>| async move { ready(&state, reasons) }),
        )
}

/// Answering at all means the instance started: it serves only once started.
async fn started() -> Json<HealthReport> {
    Json(HealthReport::of(Vec::new()))
}

/// `503` only when the health monitor stopped reporting, never because of a dependency.
fn live(state: &AppState, reasons: Reasons) -> (StatusCode, Json<HealthReport>) {
    answer(
        reasons.apply(health::liveness(state.health(), state.health_interval())),
        |report| report.status() != Status::Down,
    )
}

/// The monitor's latest report and whether the instance drains; `503` unless ready.
fn ready(state: &AppState, reasons: Reasons) -> (StatusCode, Json<HealthReport>) {
    answer(
        reasons.apply(health::readiness(state.health(), state.draining())),
        HealthReport::ready,
    )
}

fn answer(
    report: HealthReport,
    passes: impl Fn(&HealthReport) -> bool,
) -> (StatusCode, Json<HealthReport>) {
    let status = if passes(&report) {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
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
