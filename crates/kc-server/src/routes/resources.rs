//! The files login pages load, at `…/realms/{realm}/resources/{digest}/{name}`.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS,
};
use axum::response::{IntoResponse, Response};
use kc_media::MediaType;
use kc_model::realm::ImageSlots;
use kc_model::{ImageOwner, ImageSlot};
use kc_theme::RealmStyle;
use serde::Deserialize;

use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::state::AppState;

/// For the asset a path's digest names: browsers keep it for good.
const IMMUTABLE: &str = "public, max-age=31536000, immutable";
/// For another version than the path names, e.g. while instances of two releases serve a
/// rolling update: browsers ask again.
const REVALIDATE: &str = "no-cache";
const NOSNIFF: &str = "nosniff";
/// For a realm's images: nothing in one, such as an SVG's script, runs when it is opened alone.
const SANDBOX: &str = "default-src 'none'; style-src 'unsafe-inline'; sandbox";

#[derive(Deserialize)]
pub(crate) struct Target {
    digest: String,
    name: String,
}

#[derive(Deserialize)]
pub(crate) struct Version {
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

/// The stylesheet of the realm's theme settings, empty when they set nothing. A page rendered
/// with other settings, before a change or by an instance that has not seen it yet, names
/// another digest; it gets the current stylesheet, not kept.
pub(crate) async fn realm_stylesheet(
    request: RealmRequest,
    Path(version): Path<Version>,
) -> Response {
    let style = RealmStyle::of(&request.realm.theme);
    let current = style
        .as_ref()
        .is_some_and(|style| style.digest() == version.digest);
    let content = style
        .map(|style| style.content().to_owned())
        .unwrap_or_default();
    file(MediaType::Css, caching(current), content)
}

pub(crate) async fn logo(
    request: RealmRequest,
    Path(version): Path<Version>,
) -> Result<Response, ApiError> {
    theme_image(request, &version, ImageSlot::Logo).await
}

pub(crate) async fn panel(
    request: RealmRequest,
    Path(version): Path<Version>,
) -> Result<Response, ApiError> {
    theme_image(request, &version, ImageSlot::Panel).await
}

/// The realm's image in `slot`, a 404 without one. A page shown before the image changed names
/// another digest; it gets the current image, not kept.
async fn theme_image(
    request: RealmRequest,
    version: &Version,
    slot: ImageSlot,
) -> Result<Response, ApiError> {
    let Some(current) = request.realm.theme.image(slot) else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    let image = request
        .tx
        .theme_images()
        .get(request.realm.context(), ImageOwner::Realm, current)
        .await?;
    Ok(image.map_or_else(
        || StatusCode::NOT_FOUND.into_response(),
        |image| {
            let file = file(
                image.image_type.media_type(),
                caching(image.digest.as_str() == version.digest),
                image.content,
            );
            ([(CONTENT_SECURITY_POLICY, SANDBOX)], file).into_response()
        },
    ))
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
