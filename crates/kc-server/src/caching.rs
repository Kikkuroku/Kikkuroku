//! Answers no cache keeps: those of the admin and account APIs carry accounts, settings and,
//! in exports, secrets.

use axum::http::HeaderValue;
use axum::http::header::CACHE_CONTROL;
use tower_http::set_header::SetResponseHeaderLayer;

const NO_STORE: HeaderValue = HeaderValue::from_static("no-store");

/// Sets `Cache-Control: no-store` on answers that name no caching of their own.
pub(crate) fn no_store() -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::if_not_present(CACHE_CONTROL, NO_STORE)
}
