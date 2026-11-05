//! The images of the realm's theme settings, at `…/settings/theme/{image}`: `logo` and `panel`.

use kc_model::realm::ImageSlots;
use kc_model::{AdminResource, ImageDigest, ImageOwner, ImageSlot, Realm};
use schemars::JsonSchema;
use serde::Deserialize;

use super::upload::Upload;
use crate::api::{Api, Binary, Doc, THEME_IMAGE, put};
use crate::error::AdminError;
use crate::extract::Ids;
use crate::representation::settings::{SettingsGroup, ThemeSettingsRepresentation};
use crate::request::{AdminRequest, Change, ManageRealm};
use crate::routes::realm_route;
use crate::version::{Precondition, Versioned};
use crate::vocabulary::{capture, segment, settings, tag};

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
    upload: Upload,
) -> Result<Versioned<ThemeSettingsRepresentation>, AdminError> {
    precondition.check(&ThemeSettingsRepresentation::read(&request.realm))?;
    let digest = upload.store(&request, ImageOwner::Realm).await?;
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
        .retain(request.context(), ImageOwner::Realm, &theme.images())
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
