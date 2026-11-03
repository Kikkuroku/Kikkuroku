use axum::Router;
use axum::extract::{FromRef, State};
use axum::http::HeaderValue;
use axum::http::header::CONTENT_TYPE;
use axum::response::IntoResponse;
use axum::routing::get;

use crate::health::Reasons;
use crate::paths;
use crate::routes;
use crate::state::AppState;
use crate::telemetry::Metrics;

/// Media type of the Prometheus text exposition format.
const PROMETHEUS_TEXT: &str = "text/plain; version=0.0.4; charset=utf-8";

#[derive(Clone, Debug)]
struct ManagementState {
    app: AppState,
    metrics: Metrics,
}

impl FromRef<ManagementState> for AppState {
    fn from_ref(state: &ManagementState) -> Self {
        state.app.clone()
    }
}

impl FromRef<ManagementState> for Metrics {
    fn from_ref(state: &ManagementState) -> Self {
        state.metrics.clone()
    }
}

/// Routes of the management listener: health and metrics.
pub fn management_app(app: AppState, metrics: Metrics) -> Router {
    routes::health(Reasons::Shown)
        .route(paths::METRICS, get(render))
        .with_state(ManagementState { app, metrics })
}

async fn render(State(metrics): State<Metrics>) -> impl IntoResponse {
    (
        [(
            CONTENT_TYPE,
            const { HeaderValue::from_static(PROMETHEUS_TEXT) },
        )],
        metrics.render(),
    )
}
