//! The images of the realm's theme settings, at `…/settings/theme/{image}`: `logo` and `panel`.

use axum::extract::{FromRequest, Request};
use kc_crypto::sha256_hex;
use kc_model::{AdminResource, ImageDigest, ImageSlot, ImageType, Realm, ThemeImage};
use schemars::JsonSchema;
use serde::Deserialize;

use super::realm_route;
use crate::api::{Api, Binary, Doc, THEME_IMAGE, put};
use crate::error::AdminError;
use crate::extract::{Ids, media_type};
use crate::representation::settings::{SettingsGroup, ThemeSettingsRepresentation};
use crate::request::{AdminRequest, Change, ManageRealm};
use crate::version::{Precondition, Versioned};
use crate::vocabulary::{capture, limit, segment, settings, tag};

#[derive(Debug, Deserialize, JsonSchema)]
struct ImagePath {
    image: ImageSlot,
}

pub(super) fn routes() -> Api {
    Api::new(tag::SETTINGS).route(
        &realm_route(&[segment::SETTINGS, settings::THEME, capture::IMAGE]),
        put(
            replace,
            Doc::new("Replace an image of the realm's theme: PNG, JPEG, WebP or SVG")
                .body_in::<Binary>(THEME_IMAGE)
                .ok::<ThemeSettingsRepresentation>()
                .versioned(),
        )
        .delete(
            remove,
            Doc::new("Remove an image of the realm's theme")
                .ok::<ThemeSettingsRepresentation>()
                .versioned(),
        ),
    )
}

async fn replace(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<ImagePath>,
    precondition: Precondition,
    image: Upload,
) -> Result<Versioned<ThemeSettingsRepresentation>, AdminError> {
    precondition.check(&ThemeSettingsRepresentation::read(&request.realm))?;
    let digest = image.digest.clone();
    request
        .tx
        .theme_images()
        .put(ThemeImage::new(
            request.context(),
            image.digest,
            image.image_type,
            image.content,
        ))
        .await?;
    Box::pin(shown(request, path.image, Some(digest))).await
}

async fn remove(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<ImagePath>,
    precondition: Precondition,
) -> Result<Versioned<ThemeSettingsRepresentation>, AdminError> {
    precondition.check(&ThemeSettingsRepresentation::read(&request.realm))?;
    Box::pin(shown(request, path.image, None)).await
}

/// Stores the realm showing `image` in `slot`, and deletes the images it shows no more.
async fn shown(
    request: AdminRequest<ManageRealm>,
    slot: ImageSlot,
    image: Option<ImageDigest>,
) -> Result<Versioned<ThemeSettingsRepresentation>, AdminError> {
    let theme = request.realm.theme.clone().with_image(slot, image);
    request
        .tx
        .theme_images()
        .retain(request.context(), &theme.images())
        .await?;
    let stored = request
        .tx
        .realms()
        .update(Realm {
            theme,
            ..request.realm.clone()
        })
        .await?;
    let response = ThemeSettingsRepresentation::read(&stored);
    let change = Change::update(
        AdminResource::Realm,
        &[segment::SETTINGS, settings::THEME, slot.as_str()],
    )
    .with_representation(&response);
    request.with_realm(stored).commit([change]).await?;
    Versioned::new(response)
}

/// The image a request's body holds: in a format the pages show, as its `Content-Type` names
/// and its first bytes confirm, and at most [`limit::THEME_IMAGE_BYTES`] long.
struct Upload {
    digest: ImageDigest,
    image_type: ImageType,
    content: Vec<u8>,
}

impl<S: Send + Sync> FromRequest<S> for Upload {
    type Rejection = AdminError;

    async fn from_request(request: Request, _: &S) -> Result<Self, Self::Rejection> {
        let declared = media_type(request.headers())
            .and_then(ImageType::of_media_type)
            .ok_or_else(AdminError::unsupported_media_type)?;
        let content = axum::body::to_bytes(request.into_body(), limit::THEME_IMAGE_BYTES)
            .await
            .map_err(|_| {
                AdminError::invalid_request(format!(
                    "an image of the theme has at most {} bytes",
                    limit::THEME_IMAGE_BYTES
                ))
            })?;
        if ImageType::of(&content) != Some(declared) {
            return Err(AdminError::unsupported_media_type());
        }
        let digest =
            ImageDigest::parse(&sha256_hex(&content)).map_err(|_| AdminError::internal())?;
        Ok(Self {
            digest,
            image_type: declared,
            content: content.to_vec(),
        })
    }
}
