//! CORS for the browser admin UI: only its origins may call the API from browsers, with bearer
//! tokens and never with cookies. Answers to every other origin carry no CORS headers.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    ACCESS_CONTROL_EXPOSE_HEADERS, ACCESS_CONTROL_MAX_AGE, ORIGIN, VARY,
};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{AppendHeaders, IntoResponse, Response};
use kc_core::AdminUi;
use kc_model::WebOrigin;

use crate::vocabulary::cors;

/// The origins of the browser admin UI.
pub(crate) type UiOrigins = Arc<BTreeSet<WebOrigin>>;

/// `routes` whose every answer `ui` may read, those of the layers `routes` already has
/// included.
pub fn cross_origin<S: Clone + Send + Sync + 'static>(
    routes: Router<S>,
    ui: &AdminUi,
) -> Router<S> {
    let origins: UiOrigins = Arc::new(ui.origins());
    routes.route_layer(from_fn_with_state(origins, readable))
}

async fn readable(State(origins): State<UiOrigins>, request: Request, next: Next) -> Response {
    let origin = granted(&origins, &request);
    let answer = next.run(request).await;
    match origin {
        Some(origin) => (AppendHeaders(granting(origin)), answer).into_response(),
        None => answer,
    }
}

/// Answers the admin UI's preflight requests; [`cross_origin`] names the origin on the answer.
pub(crate) async fn preflights(
    State(origins): State<UiOrigins>,
    request: Request,
    next: Next,
) -> Response {
    if request.method() == Method::OPTIONS && granted(&origins, &request).is_some() {
        preflight()
    } else {
        next.run(request).await
    }
}

/// The request's origin, when it is one of `origins`.
fn granted(origins: &BTreeSet<WebOrigin>, request: &Request) -> Option<HeaderValue> {
    request
        .headers()
        .get(ORIGIN)
        .filter(|origin| allowed(origins, origin))
        .cloned()
}

fn allowed(origins: &BTreeSet<WebOrigin>, origin: &HeaderValue) -> bool {
    origin
        .to_str()
        .is_ok_and(|origin| origins.iter().any(|allowed| allowed.as_str() == origin))
}

fn preflight() -> Response {
    let allowed = [
        (
            ACCESS_CONTROL_ALLOW_METHODS,
            const { HeaderValue::from_static(cors::ALLOWED_METHODS) },
        ),
        (
            ACCESS_CONTROL_ALLOW_HEADERS,
            const { HeaderValue::from_static(cors::ALLOWED_HEADERS) },
        ),
        (
            ACCESS_CONTROL_MAX_AGE,
            const { HeaderValue::from_static(cors::MAX_AGE) },
        ),
    ];
    (StatusCode::NO_CONTENT, AppendHeaders(allowed)).into_response()
}

/// The headers letting `origin` read the answer.
fn granting(origin: HeaderValue) -> [(HeaderName, HeaderValue); 3] {
    [
        (ACCESS_CONTROL_ALLOW_ORIGIN, origin),
        (VARY, HeaderValue::from_name(ORIGIN)),
        (
            ACCESS_CONTROL_EXPOSE_HEADERS,
            const { HeaderValue::from_static(cors::EXPOSED_HEADERS) },
        ),
    ]
}
