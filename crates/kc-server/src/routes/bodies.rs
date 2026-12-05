use axum::Router;
use axum::body::HttpBody;
use axum::extract::{DefaultBodyLimit, Request};
use axum::http::StatusCode;
use axum::middleware::{Next, from_fn};
use axum::response::{IntoResponse, Response};

use crate::state::AppState;

/// The largest body the protocol endpoints read: forms of parameters, assertions and tokens.
pub(crate) const PROTOCOL_BODY_BYTES: usize = 64 * 1024;

/// `routes` reading bodies of at most [`PROTOCOL_BODY_BYTES`]: a longer body is answered 413
/// when its length is declared, and is not read beyond the limit otherwise.
pub(crate) fn bounded(routes: Router<AppState>) -> Router<AppState> {
    routes
        .route_layer(DefaultBodyLimit::max(PROTOCOL_BODY_BYTES))
        .route_layer(from_fn(refuse_oversized))
}

async fn refuse_oversized(request: Request, next: Next) -> Response {
    if oversized(request.body().size_hint().lower()) {
        StatusCode::PAYLOAD_TOO_LARGE.into_response()
    } else {
        next.run(request).await
    }
}

fn oversized(declared: u64) -> bool {
    !usize::try_from(declared).is_ok_and(|declared| declared <= PROTOCOL_BODY_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bodies_declared_beyond_the_limit_are_oversized() {
        let limit = u64::try_from(PROTOCOL_BODY_BYTES).unwrap();
        assert!(!oversized(0));
        assert!(!oversized(limit));
        assert!(oversized(limit + 1));
        assert!(oversized(u64::MAX));
    }
}
