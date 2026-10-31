//! CORS: browsers call the API from the web origins of the token's client. Preflight requests
//! carry no token, so they are granted to any origin; the actual request's answer is readable
//! only from the origins of the client its token was issued to.

use std::collections::BTreeSet;
use std::sync::{Arc, OnceLock};

use axum::extract::Request;
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    ACCESS_CONTROL_MAX_AGE, ORIGIN, VARY,
};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{AppendHeaders, IntoResponse, Response};
use kc_model::Client;
use kc_oidc::allowed_origins;

use crate::vocabulary::cors;

/// The origins the answer may be read from, set once the request's token named its client.
#[derive(Debug, Clone, Default)]
pub(crate) struct AllowedOrigins(Arc<OnceLock<BTreeSet<String>>>);

impl AllowedOrigins {
    pub(crate) fn allow(&self, client: &Client) {
        let _ = self.0.set(allowed_origins(client));
    }

    fn allows(&self, origin: &HeaderValue) -> bool {
        self.0
            .get()
            .is_some_and(|allowed| origin.to_str().is_ok_and(|origin| allowed.contains(origin)))
    }
}

/// Answers preflight requests, and grants the request's origin when the token's client lists
/// it.
pub(crate) async fn cors(mut request: Request, next: Next) -> Response {
    let origin = request.headers().get(ORIGIN).cloned();
    if request.method() == Method::OPTIONS {
        return preflight(origin);
    }
    let allowed = AllowedOrigins::default();
    request.extensions_mut().insert(allowed.clone());
    let response = next.run(request).await;
    let granted = origin
        .filter(|origin| allowed.allows(origin))
        .into_iter()
        .flat_map(granting);
    (AppendHeaders(granted), response).into_response()
}

/// Any origin may ask what the API allows; the answer to the actual request decides.
fn preflight(origin: Option<HeaderValue>) -> Response {
    let allowed = origin.into_iter().flat_map(|origin| {
        granting(origin).into_iter().chain([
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
        ])
    });
    (StatusCode::NO_CONTENT, AppendHeaders(allowed)).into_response()
}

/// The headers letting `origin` read the answer.
fn granting(origin: HeaderValue) -> [(HeaderName, HeaderValue); 2] {
    [
        (ACCESS_CONTROL_ALLOW_ORIGIN, origin),
        (VARY, HeaderValue::from_name(ORIGIN)),
    ]
}
