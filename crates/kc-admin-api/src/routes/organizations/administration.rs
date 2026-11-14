use axum::Json;
use axum::http::StatusCode;
use kc_model::AdminResource;

use super::super::users::{self, UserPath};
use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::{AdminAppointment, OrganizationMemberRepresentation};
use crate::request::{AdminRequest, Change, ManageOrganization};

use super::members::{member, represent_member};
use super::{OrganizationPath, administration_path, find};

/// Idempotent.
pub(super) async fn appoint(
    request: AdminRequest<ManageOrganization>,
    Ids(path): Ids<OrganizationPath>,
    Ids(user): Ids<UserPath>,
    Body(body): Body<AdminAppointment>,
) -> Result<Json<OrganizationMemberRepresentation>, AdminError> {
    let organization = find(&request, path.organization).await?;
    let user = users::find(&request, user.user).await?;
    let current = member(&request, organization.id, user.id).await?;
    let appointed = current.clone().with_admin(Some(body.access.into()));
    let representation = represent_member(&request, appointed.clone()).await?;
    if appointed == current {
        request.close().await?;
    } else {
        request
            .tx
            .organizations()
            .update_member(request.context(), appointed)
            .await?;
        let change = Change::update(
            AdminResource::OrganizationMembership,
            &administration_path(&organization, &user),
        )
        .with_representation(&representation);
        request.commit([change]).await?;
    }
    Ok(Json(representation))
}

/// 404 for members who are no admins.
pub(super) async fn dismiss(
    request: AdminRequest<ManageOrganization>,
    Ids(path): Ids<OrganizationPath>,
    Ids(user): Ids<UserPath>,
) -> Result<StatusCode, AdminError> {
    let organization = find(&request, path.organization).await?;
    let user = users::find(&request, user.user).await?;
    let current = member(&request, organization.id, user.id).await?;
    if current.admin.is_none() {
        return Err(AdminError::not_found());
    }
    request
        .tx
        .organizations()
        .update_member(request.context(), current.with_admin(None))
        .await?;
    let change = Change::delete(
        AdminResource::OrganizationMembership,
        &administration_path(&organization, &user),
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
