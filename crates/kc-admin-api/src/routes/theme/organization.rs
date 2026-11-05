//! An organization's theme, at `…/organizations/{organization}/theme`, and its images at
//! `…/theme/{image}`.

use kc_model::realm::ImageSlots;
use kc_model::{AdminResource, ImageDigest, ImageOwner, ImageSlot, Organization, OrganizationId};
use schemars::JsonSchema;
use serde::Deserialize;

use super::upload::Upload;
use crate::api::{Api, Binary, Doc, THEME_IMAGE, get, put};
use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::OrganizationThemeRepresentation;
use crate::request::{AdminRequest, Change, ManageOrganization, ViewOrganization};
use crate::routes::organizations::{OrganizationPath, find};
use crate::routes::realm_route;
use crate::version::{Precondition, Versioned};
use crate::vocabulary::{capture, segment, settings, tag};

#[derive(Debug, Deserialize, JsonSchema)]
struct ImagePath {
    organization: OrganizationId,
    image: ImageSlot,
}

pub(super) fn routes() -> Api {
    let theme = |rest: &[&str]| {
        realm_route(
            &[
                &[
                    segment::ORGANIZATIONS,
                    capture::ORGANIZATION,
                    settings::THEME,
                ],
                rest,
            ]
            .concat(),
        )
    };
    Api::new(tag::ORGANIZATIONS)
        .route(
            &theme(&[]),
            get(
                read,
                Doc::new("Read an organization's theme")
                    .ok::<OrganizationThemeRepresentation>()
                    .versioned(),
            )
            .put(
                replace,
                Doc::new("Replace an organization's layout and colour; images stay")
                    .body::<OrganizationThemeRepresentation>()
                    .ok::<OrganizationThemeRepresentation>()
                    .versioned(),
            ),
        )
        .route(
            &theme(&[capture::IMAGE]),
            put(
                replace_image,
                Doc::new("Replace an image of an organization's theme: PNG, JPEG, WebP or SVG")
                    .body_in::<Binary>(THEME_IMAGE)
                    .ok::<OrganizationThemeRepresentation>()
                    .versioned(),
            )
            .delete(
                remove_image,
                Doc::new("Remove an image of an organization's theme")
                    .ok::<OrganizationThemeRepresentation>()
                    .versioned(),
            ),
        )
}

async fn read(
    request: AdminRequest<ViewOrganization>,
    Ids(path): Ids<OrganizationPath>,
) -> Result<Versioned<OrganizationThemeRepresentation>, AdminError> {
    let organization = find(&request, path.organization).await?;
    request.close().await?;
    Versioned::new(OrganizationThemeRepresentation::from(&organization.theme))
}

async fn replace(
    request: AdminRequest<ManageOrganization>,
    Ids(path): Ids<OrganizationPath>,
    precondition: Precondition,
    Body(body): Body<OrganizationThemeRepresentation>,
) -> Result<Versioned<OrganizationThemeRepresentation>, AdminError> {
    let organization = find(&request, path.organization).await?;
    precondition.check(&OrganizationThemeRepresentation::from(&organization.theme))?;
    let theme = body.apply(organization.theme.clone())?;
    Box::pin(stored(
        request,
        Organization {
            theme,
            ..organization
        },
        &[],
    ))
    .await
}

async fn replace_image(
    request: AdminRequest<ManageOrganization>,
    Ids(path): Ids<ImagePath>,
    precondition: Precondition,
    upload: Upload,
) -> Result<Versioned<OrganizationThemeRepresentation>, AdminError> {
    let organization = find(&request, path.organization).await?;
    precondition.check(&OrganizationThemeRepresentation::from(&organization.theme))?;
    let digest = upload
        .store(&request, ImageOwner::Organization(organization.id))
        .await?;
    Box::pin(shown(request, organization, path.image, Some(digest))).await
}

async fn remove_image(
    request: AdminRequest<ManageOrganization>,
    Ids(path): Ids<ImagePath>,
    precondition: Precondition,
) -> Result<Versioned<OrganizationThemeRepresentation>, AdminError> {
    let organization = find(&request, path.organization).await?;
    precondition.check(&OrganizationThemeRepresentation::from(&organization.theme))?;
    Box::pin(shown(request, organization, path.image, None)).await
}

/// Stores `organization` showing `image` in `slot`, and deletes the images it shows no more.
async fn shown(
    request: AdminRequest<ManageOrganization>,
    organization: Organization,
    slot: ImageSlot,
    image: Option<ImageDigest>,
) -> Result<Versioned<OrganizationThemeRepresentation>, AdminError> {
    let theme = organization.theme.clone().with_image(slot, image);
    request
        .tx
        .theme_images()
        .retain(
            request.context(),
            ImageOwner::Organization(organization.id),
            &theme.images(),
        )
        .await?;
    Box::pin(stored(
        request,
        Organization {
            theme,
            ..organization
        },
        &[slot.as_str()],
    ))
    .await
}

/// Stores `organization` and records the change of its theme at `rest` below it.
async fn stored(
    request: AdminRequest<ManageOrganization>,
    organization: Organization,
    rest: &[&str],
) -> Result<Versioned<OrganizationThemeRepresentation>, AdminError> {
    let organization = request.tx.organizations().update(organization).await?;
    let response = OrganizationThemeRepresentation::from(&organization.theme);
    let id = organization.id.to_string();
    let path: Vec<&str> = [segment::ORGANIZATIONS, &id, settings::THEME]
        .into_iter()
        .chain(rest.iter().copied())
        .collect();
    let change = Change::update(AdminResource::Organization, &path).with_representation(&response);
    request.commit([change]).await?;
    Versioned::new(response)
}
