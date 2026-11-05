//! The files login pages load, at `…/realms/{realm}/resources/{digest}/{name}`, and those of
//! pages showing an organization's theme at `…/resources/organizations/{organization}/…`.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
use axum::response::{IntoResponse, Response};
use kc_media::MediaType;
use serde::Deserialize;

use crate::state::AppState;

mod shown;
mod theme;

pub(crate) use self::theme::{
    logo, organization_logo, organization_panel, organization_stylesheet, panel, stylesheet,
};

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

#[derive(Deserialize)]
pub(crate) struct Version {
    digest: String,
}

#[derive(Deserialize)]
pub(crate) struct OrganizationVersion {
    organization: kc_model::OrganizationId,
    digest: String,
}

/// The theme's asset `name`. A page of another release, or of the theme before the operator
/// changed it, names another digest; it gets the current asset, not kept, rather than none.
pub(crate) async fn asset(State(state): State<AppState>, Path(target): Path<Target>) -> Response {
    let theme = state.oidc().theme.current();
    match theme.asset(&target.name) {
        Some(asset) => file(
            asset.media_type(),
            caching(asset.digest() == target.digest),
            asset.content().to_vec(),
        ),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

const fn caching(current: bool) -> &'static str {
    if current { IMMUTABLE } else { REVALIDATE }
}

fn file(media_type: MediaType, caching: &'static str, content: impl IntoResponse) -> Response {
    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, media_type.as_str()),
            (CACHE_CONTROL, caching),
            (X_CONTENT_TYPE_OPTIONS, NOSNIFF),
        ],
        content,
    )
        .into_response()
}
