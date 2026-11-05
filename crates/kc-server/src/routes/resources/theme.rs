//! The theme files of a realm's pages, or of the pages of logins for one of its organizations:
//! the stylesheet of the shown settings and the images.

use axum::extract::Path;
use axum::http::StatusCode;
use axum::http::header::CONTENT_SECURITY_POLICY;
use axum::response::{IntoResponse, Response};
use kc_media::MediaType;
use kc_model::{ImageSlot, OrganizationId};
use kc_theme::RealmStyle;

use super::shown::Shown;
use super::{OrganizationVersion, Version, caching, file};
use crate::context::RealmRequest;
use crate::error::ApiError;

/// For theme images: nothing in one, such as an SVG's script, runs when it is opened alone.
const SANDBOX: &str = "default-src 'none'; style-src 'unsafe-inline'; sandbox";

pub(crate) async fn stylesheet(
    request: RealmRequest,
    Path(version): Path<Version>,
) -> Result<Response, ApiError> {
    let shown = Shown::of(&request, None).await?;
    Ok(stylesheet_of(&shown, &version.digest))
}

pub(crate) async fn organization_stylesheet(
    request: RealmRequest,
    Path(version): Path<OrganizationVersion>,
) -> Result<Response, ApiError> {
    let shown = Shown::of(&request, Some(version.organization)).await?;
    Ok(stylesheet_of(&shown, &version.digest))
}

pub(crate) async fn logo(
    request: RealmRequest,
    Path(version): Path<Version>,
) -> Result<Response, ApiError> {
    image(request, None, &version.digest, ImageSlot::Logo).await
}

pub(crate) async fn panel(
    request: RealmRequest,
    Path(version): Path<Version>,
) -> Result<Response, ApiError> {
    image(request, None, &version.digest, ImageSlot::Panel).await
}

pub(crate) async fn organization_logo(
    request: RealmRequest,
    Path(version): Path<OrganizationVersion>,
) -> Result<Response, ApiError> {
    let organization = Some(version.organization);
    image(request, organization, &version.digest, ImageSlot::Logo).await
}

pub(crate) async fn organization_panel(
    request: RealmRequest,
    Path(version): Path<OrganizationVersion>,
) -> Result<Response, ApiError> {
    let organization = Some(version.organization);
    image(request, organization, &version.digest, ImageSlot::Panel).await
}

/// The stylesheet of the shown settings, empty when they set nothing. A page rendered with
/// other settings, before a change or by an instance that has not seen it yet, names another
/// digest; it gets the current stylesheet, not kept.
fn stylesheet_of(shown: &Shown, digest: &str) -> Response {
    let style = RealmStyle::of(&shown.settings);
    let current = style.as_ref().is_some_and(|style| style.digest() == digest);
    let content = style
        .map(|style| style.content().to_owned())
        .unwrap_or_default();
    file(MediaType::Css, caching(current), content)
}

/// The shown image in `slot`, a 404 without one. A page shown before the image changed names
/// another digest; it gets the current image, not kept.
async fn image(
    request: RealmRequest,
    organization: Option<OrganizationId>,
    digest: &str,
    slot: ImageSlot,
) -> Result<Response, ApiError> {
    let shown = Shown::of(&request, organization).await?;
    let Some((owner, current)) = shown.image(&request.realm.theme, slot) else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    let image = request
        .tx
        .theme_images()
        .get(request.realm.context(), owner, current)
        .await?;
    Ok(image.map_or_else(
        || StatusCode::NOT_FOUND.into_response(),
        |image| {
            let file = file(
                image.image_type.media_type(),
                caching(image.digest.as_str() == digest),
                image.content,
            );
            ([(CONTENT_SECURITY_POLICY, SANDBOX)], file).into_response()
        },
    ))
}
