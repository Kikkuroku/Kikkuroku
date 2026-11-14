use axum::Router;
use axum::extract::{FromRef, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use kc_crypto::{hash_secret, verify_secret};
use kc_media::MediaType;
use kc_model::SecretHash;
use kc_oidc::vocabulary::{scheme, separator};

use crate::health::Reasons;
use crate::paths;
use crate::routes;
use crate::state::AppState;
use crate::telemetry::Metrics;

#[derive(Clone, Debug)]
struct ManagementState {
    app: AppState,
    metrics: Metrics,
    /// The hash of `management.metrics_token`.
    token: Option<SecretHash>,
}

impl FromRef<ManagementState> for AppState {
    fn from_ref(state: &ManagementState) -> Self {
        state.app.clone()
    }
}

/// Routes of the management listener: health and metrics.
pub fn management_app(app: AppState, metrics: Metrics) -> Router {
    let token = app
        .config()
        .management
        .metrics_token
        .as_ref()
        .map(|token| hash_secret(token.expose()));
    routes::health(Reasons::Shown)
        .route(paths::METRICS, get(render))
        .with_state(ManagementState {
            app,
            metrics,
            token,
        })
}

async fn render(State(state): State<ManagementState>, headers: HeaderMap) -> Response {
    if !authorized(state.token.as_ref(), &headers) {
        return (
            StatusCode::UNAUTHORIZED,
            [(WWW_AUTHENTICATE, HeaderValue::from_static(scheme::BEARER))],
        )
            .into_response();
    }
    (
        [(
            CONTENT_TYPE,
            const { HeaderValue::from_static(MediaType::PrometheusText.as_str()) },
        )],
        state.metrics.render(),
    )
        .into_response()
}

/// Whether `headers` carry the bearer token `token` hashes; anything goes without one.
fn authorized(token: Option<&SecretHash>, headers: &HeaderMap) -> bool {
    token.is_none_or(|hash| {
        headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split_once(separator::SCHEME))
            .filter(|(name, _)| name.eq_ignore_ascii_case(scheme::BEARER))
            .is_some_and(|(_, presented)| verify_secret(hash, presented))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "a-metrics-token-of-the-operator";

    fn bearer(token: &str) -> HeaderMap {
        HeaderMap::from_iter([(
            AUTHORIZATION,
            HeaderValue::try_from(format!("{}{}{token}", scheme::BEARER, separator::SCHEME))
                .unwrap(),
        )])
    }

    #[test]
    fn metrics_ask_for_the_token_when_one_is_set() {
        let hash = hash_secret(TOKEN);
        assert!(authorized(Some(&hash), &bearer(TOKEN)));
        assert!(!authorized(Some(&hash), &bearer("another-token")));
        assert!(!authorized(Some(&hash), &HeaderMap::new()));
        assert!(authorized(None, &HeaderMap::new()));
    }
}
