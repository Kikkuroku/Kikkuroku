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
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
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
    let mut response = next.run(request).await;
    if let Some(origin) = origin.filter(|origin| allowed.allows(origin)) {
        let headers = response.headers_mut();
        headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        headers.insert(VARY, HeaderValue::from_name(ORIGIN));
    }
    response
}

fn preflight(origin: Option<HeaderValue>) -> Response {
    let mut response = StatusCode::NO_CONTENT.into_response();
    if let Some(origin) = origin {
        let headers = response.headers_mut();
        headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        headers.insert(
            ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static(cors::ALLOWED_METHODS),
        );
        headers.insert(
            ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static(cors::ALLOWED_HEADERS),
        );
        headers.insert(
            ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static(cors::MAX_AGE),
        );
        headers.insert(VARY, HeaderValue::from_name(ORIGIN));
    }
    response
}
