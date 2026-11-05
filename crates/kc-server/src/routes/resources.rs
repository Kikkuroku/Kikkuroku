//! The files login pages load, at `…/realms/{realm}/resources/{digest}/{name}`.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::state::AppState;

/// For the asset a path's digest names: browsers keep it for good.
const IMMUTABLE: &str = "public, max-age=31536000, immutable";
/// For another version than the path names, e.g. while instances of two releases serve a
/// rolling update: browsers ask again.
const REVALIDATE: &str = "no-cache";
const NOSNIFF: &str = "nosniff";

#[derive(Deserialize)]
pub(crate) struct Target {
    digest: String,
    name: String,
}

/// The theme's asset `name`. A page of another release names another digest; it gets this
/// release's asset, not kept, rather than none.
pub(crate) async fn asset(State(state): State<AppState>, Path(target): Path<Target>) -> Response {
    match state.oidc().theme.asset(&target.name) {
        Some(asset) => {
            let caching = if asset.digest() == target.digest {
                IMMUTABLE
            } else {
                REVALIDATE
            };
            (
                StatusCode::OK,
                [
                    (CONTENT_TYPE, asset.media_type().as_str()),
                    (CACHE_CONTROL, caching),
                    (X_CONTENT_TYPE_OPTIONS, NOSNIFF),
                ],
                asset.content(),
            )
                .into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
