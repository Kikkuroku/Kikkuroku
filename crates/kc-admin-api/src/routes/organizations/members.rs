use std::collections::BTreeMap;

use axum::Json;
use futures::{StreamExt, TryStreamExt, stream};
use kc_model::vocabulary::event_detail;
use kc_model::{
    AdminResource, EventKind, LoginEvent, Organization, OrganizationId, OrganizationMember, UserId,
};

use super::super::users::{self, UserPath};
use crate::error::AdminError;
use crate::extract::{Ids, Params};
use crate::paging::{PageParams, Paged};
use crate::representation::{
    OrganizationMemberRepresentation, OrganizationRepresentation, UserRepresentation,
};
use crate::request::{AdminRequest, Change, ViewOrganization, ViewUsers};
use crate::vocabulary::segment;

use super::{OrganizationPath, find};

/// `kind`, `join_organization` or `leave_organization`, about `member`.
pub(super) fn membership_event<P>(
    request: &AdminRequest<P>,
    kind: EventKind,
    member: &OrganizationMember,
) -> LoginEvent {
    request.user_event(kind, member.user_id).with_detail(
        event_detail::ORGANIZATION,
        member.organization_id.to_string(),
    )
}

/// Deletes a managed member, unless they hold admin roles the actor does not.
pub(super) async fn delete_user<P>(
    request: &AdminRequest<P>,
    user: UserId,
) -> Result<Change, AdminError> {
    request.may_manage(user).await?;
    request.tx.users().delete(request.context(), user).await?;
    let id = user.to_string();
    Ok(Change::delete(AdminResource::User, &[segment::USERS, &id]))
}

/// Sorted by user id.
pub(super) async fn members(
    request: AdminRequest<ViewOrganization>,
    Ids(path): Ids<OrganizationPath>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<OrganizationMemberRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let organization = find(&request, path.organization).await?;
    let members = request
        .tx
        .organizations()
        .members(request.context(), organization.id, paging.probe())
        .await?;
    let represented: Vec<OrganizationMemberRepresentation> = stream::iter(members)
        .then(|member| represent_member(&request, member))
        .try_collect()
        .await?;
    request.close().await?;
    Ok(Json(paging.finish(represented, |member| member)))
}

pub(super) async fn represent_member<P>(
    request: &AdminRequest<P>,
    member: OrganizationMember,
) -> Result<OrganizationMemberRepresentation, AdminError> {
    let user = users::find(request, member.user_id).await?;
    Ok(OrganizationMemberRepresentation {
        user: UserRepresentation::of(&user, &request.realm),
        membership_type: member.membership_type.into(),
        admin: member.admin.map(Into::into),
    })
}

/// The member `user` of `organization`.
pub(super) async fn member<P>(
    request: &AdminRequest<P>,
    organization: OrganizationId,
    user: UserId,
) -> Result<OrganizationMember, AdminError> {
    request
        .tx
        .organizations()
        .membership(request.context(), organization, user)
        .await?
        .ok_or_else(AdminError::not_found)
}

/// The organizations the user is a member of, sorted by name.
pub(super) async fn of_user(
    request: AdminRequest<ViewUsers>,
    Ids(path): Ids<UserPath>,
) -> Result<Json<Vec<OrganizationRepresentation>>, AdminError> {
    let user = users::find(&request, path.user).await?;
    let memberships = request
        .tx
        .organizations()
        .memberships_of(request.context(), user.id)
        .await?;
    let by_name: BTreeMap<(String, OrganizationId), Organization> = stream::iter(memberships)
        .then(|member| find(&request, member.organization_id))
        .map_ok(|organization| ((organization.name.clone(), organization.id), organization))
        .try_collect()
        .await?;
    request.close().await?;
    Ok(Json(
        by_name
            .values()
            .map(OrganizationRepresentation::from)
            .collect(),
    ))
}
