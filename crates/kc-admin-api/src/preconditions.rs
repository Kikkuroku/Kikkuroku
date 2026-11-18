//! A change made against a version (`If-Match`) whose transaction loses to a concurrent change
//! answers 412: the version it was made against is outdated, so retrying it as it is cannot
//! succeed. Without `If-Match` it stays 409, to retry.

use axum::extract::Request;
use axum::http::header::IF_MATCH;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::error::{AdminError, ConcurrentModification};
use crate::violation::Refusal;

pub(crate) async fn preconditions(request: Request, next: Next) -> Response {
    let versioned = request.headers().contains_key(IF_MATCH);
    let response = next.run(request).await;
    if versioned
        && response
            .extensions()
            .get::<ConcurrentModification>()
            .is_some()
    {
        AdminError::precondition_failed(&Refusal::Outdated).into_response()
    } else {
        response
    }
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::http::header::RETRY_AFTER;
    use axum::http::{Request, StatusCode};
    use axum::middleware::from_fn;
    use axum::routing::put;
    use kc_storage::StorageError;
    use tower::ServiceExt;

    use super::*;

    const PATH: &str = "/realms/main";

    /// A change whose transaction lost to a concurrent one.
    async fn lost() -> Result<(), AdminError> {
        Err(StorageError::conflict("could not serialize access").into())
    }

    async fn answer(if_match: Option<&str>) -> Response {
        let app = Router::new()
            .route(PATH, put(lost))
            .layer(from_fn(preconditions));
        let request = if_match
            .into_iter()
            .fold(Request::put(PATH), |request, tag| {
                request.header(IF_MATCH, tag)
            })
            .body(Body::empty())
            .unwrap();
        app.oneshot(request).await.unwrap()
    }

    #[tokio::test]
    async fn a_lost_race_is_outdated_for_changes_made_against_a_version() {
        let versioned = answer(Some("\"v1\"")).await;
        assert_eq!(versioned.status(), StatusCode::PRECONDITION_FAILED);
        let unversioned = answer(None).await;
        assert_eq!(unversioned.status(), StatusCode::CONFLICT);
        assert_eq!(unversioned.headers()[RETRY_AFTER], "1");
    }

    #[tokio::test]
    async fn outages_ask_clients_to_come_back_later() {
        let outage = AdminError::from(StorageError::unavailable(std::io::Error::other(
            "connection refused",
        )))
        .into_response();
        assert_eq!(outage.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(outage.headers()[RETRY_AFTER], "5");
    }
}
