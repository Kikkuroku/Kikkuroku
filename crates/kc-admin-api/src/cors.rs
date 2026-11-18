//! CORS for the browser admin UI: only its origins may call the API from browsers, with bearer
//! tokens and never with cookies. Answers to every other origin carry no CORS headers.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    ACCESS_CONTROL_EXPOSE_HEADERS, ACCESS_CONTROL_MAX_AGE, ORIGIN, VARY,
};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{AppendHeaders, IntoResponse, Response};
use kc_model::WebOrigin;

use crate::vocabulary::cors;

/// The origins of the browser admin UI.
pub(crate) type UiOrigins = Arc<BTreeSet<WebOrigin>>;

/// Answers the admin UI's preflight requests and lets it read the actual answers.
pub(crate) async fn cors(
    State(origins): State<UiOrigins>,
    request: Request,
    next: Next,
) -> Response {
    let origin = request
        .headers()
        .get(ORIGIN)
        .filter(|origin| allowed(&origins, origin))
        .cloned();
    match origin {
        Some(origin) if request.method() == Method::OPTIONS => preflight(origin),
        Some(origin) => {
            let exposed = (
                ACCESS_CONTROL_EXPOSE_HEADERS,
                const { HeaderValue::from_static(cors::EXPOSED_HEADERS) },
            );
            let granted = granting(origin).into_iter().chain([exposed]);
            (AppendHeaders(granted), next.run(request).await).into_response()
        }
        None => next.run(request).await,
    }
}

fn allowed(origins: &BTreeSet<WebOrigin>, origin: &HeaderValue) -> bool {
    origin
        .to_str()
        .is_ok_and(|origin| origins.iter().any(|allowed| allowed.as_str() == origin))
}

fn preflight(origin: HeaderValue) -> Response {
    let allowed = granting(origin).into_iter().chain([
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
    ]);
    (StatusCode::NO_CONTENT, AppendHeaders(allowed)).into_response()
}

/// The headers letting `origin` read the answer.
fn granting(origin: HeaderValue) -> [(HeaderName, HeaderValue); 2] {
    [
        (ACCESS_CONTROL_ALLOW_ORIGIN, origin),
        (VARY, HeaderValue::from_name(ORIGIN)),
    ]
}
