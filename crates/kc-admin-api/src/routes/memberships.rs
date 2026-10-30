use axum::Json;
use axum::http::StatusCode;
use futures::{StreamExt, TryStreamExt, stream};
use kc_federation::{GrantChange, GrantRef, GroupRef};
use kc_model::AdminResource;

use super::group_owners::{GroupOwner, owner_path, owner_route};
use super::groups::{self, GroupPath};
use super::users::{UserPath, provider_grant};
use crate::api::{Api, Doc, get, put};
use crate::error::AdminError;
use crate::extract::Ids;
use crate::representation::GroupRepresentation;
use crate::request::{AdminRequest, Change};
use crate::vocabulary::{capture, segment};

pub(super) fn routes<O: GroupOwner>() -> Api {
    let groups = |rest: &[&str]| {
        owner_route::<O>(&[&[O::USERS, capture::USER, segment::GROUPS], rest].concat())
    };
    Api::new(O::MEMBERS_TAG)
        .route(
            &groups(&[]),
            get(
                list::<O>,
                Doc::new("List the user's groups").ok::<Vec<GroupRepresentation>>(),
            ),
        )
        .route(
            &groups(&[capture::GROUP]),
            put(join::<O>, Doc::new("Add the user to a group").no_content()).delete(
                leave::<O>,
                Doc::new("Remove the user from a group").no_content(),
            ),
        )
}

/// The owner's groups the user is a direct member of, sorted by name, with their paths.
async fn list<O: GroupOwner>(
    request: AdminRequest<O::ViewMemberships>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<UserPath>,
) -> Result<Json<Vec<GroupRepresentation>>, AdminError> {
    let owner = O::load(&request, owner).await?;
    let user = owner.member(&request, path.user).await?;
    let ids = request
        .tx
        .users()
        .group_memberships(request.context(), user.id)
        .await?;
    let groups = request
        .tx
        .groups()
        .get_many(request.context(), &ids)
        .await?;
    let represented: Vec<GroupRepresentation> =
        stream::iter(groups.iter().filter(|group| owner.owns(group)))
            .then(|group| {
                let request = &request;
                async move {
                    let path = request
                        .tx
                        .groups()
                        .path(request.context(), group.id)
                        .await?;
                    Ok::<_, AdminError>(GroupRepresentation::from(group).with_path(path))
                }
            })
            .try_collect()
            .await?;
    request.close().await?;
    Ok(Json(represented))
}

/// Idempotent.
async fn join<O: GroupOwner>(
    request: AdminRequest<O::Join>,
    Ids(owner): Ids<O::Path>,
    Ids(user): Ids<UserPath>,
    Ids(group): Ids<GroupPath>,
) -> Result<StatusCode, AdminError> {
    let owner = O::load(&request, owner).await?;
    let user = owner.member(&request, user.user).await?;
    let group = groups::find(&request, &owner, group.group).await?;
    request.may_hand_out_groups([group.id]).await?;
    request.may_supervise_groups([group.id]).await?;
    let joined = GrantChange::Grant(GrantRef::Group(GroupRef::Id(group.id)));
    match provider_grant(&request, &user, joined).await? {
        Some(owner) => {
            request
                .tx
                .users()
                .join_group_through(request.context(), user.id, group.id, &owner)
                .await?;
        }
        None => {
            request
                .tx
                .users()
                .join_group(request.context(), user.id, group.id)
                .await?;
        }
    }
    let (user_id, group_id) = (user.id.to_string(), group.id.to_string());
    let change = Change::create(
        AdminResource::GroupMembership,
        &owner_path(&owner, &[O::USERS, &user_id, segment::GROUPS, &group_id]),
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn leave<O: GroupOwner>(
    request: AdminRequest<O::Join>,
    Ids(owner): Ids<O::Path>,
    Ids(user): Ids<UserPath>,
    Ids(group): Ids<GroupPath>,
) -> Result<StatusCode, AdminError> {
    let owner = O::load(&request, owner).await?;
    let user = owner.member(&request, user.user).await?;
    let group = groups::find(&request, &owner, group.group).await?;
    request.may_hand_out_groups([group.id]).await?;
    request.may_supervise_groups([group.id]).await?;
    let left = GrantChange::Revoke(GrantRef::Group(GroupRef::Id(group.id)));
    provider_grant(&request, &user, left).await?;
    if !request
        .tx
        .users()
        .leave_group(request.context(), user.id, group.id)
        .await?
    {
        return Err(AdminError::not_found());
    }
    let (user_id, group_id) = (user.id.to_string(), group.id.to_string());
    let change = Change::delete(
        AdminResource::GroupMembership,
        &owner_path(&owner, &[O::USERS, &user_id, segment::GROUPS, &group_id]),
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
