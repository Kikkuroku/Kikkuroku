use axum::Json;
use axum::http::StatusCode;
use kc_core::group_subtree;
use kc_model::{AdminResource, Group, GroupId};

use super::super::group_owners::{GroupOwner, owner_path};
use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::GroupRepresentation;
use crate::request::{AdminRequest, Change, Permission};
use crate::version::{Precondition, Versioned};
use crate::vocabulary::segment;

use super::tree::check_parent;
use super::{GroupPath, find};

pub(super) async fn create<O: GroupOwner>(
    request: AdminRequest<O::Manage>,
    Ids(owner): Ids<O::Path>,
    Body(body): Body<GroupRepresentation>,
) -> Result<(StatusCode, Json<GroupRepresentation>), AdminError> {
    let owner = O::load(&request, owner).await?;
    let parent = check_parent(&request, &owner, &body).await?;
    created(request, owner, body, parent).await
}

/// A subgroup of the group the path names, whatever parent the body names.
pub(super) async fn create_child<O: GroupOwner>(
    request: AdminRequest<O::ManageOne>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<GroupPath>,
    Body(body): Body<GroupRepresentation>,
) -> Result<(StatusCode, Json<GroupRepresentation>), AdminError> {
    let owner = O::load(&request, owner).await?;
    let parent = find(&request, &owner, path.group).await?;
    let body = GroupRepresentation {
        parent_id: Some(parent.id),
        ..body
    };
    created(request, owner, body, Some(parent)).await
}

/// Creates the group `body` describes for `owner`, below `parent`; its attributes start as the
/// realm's settings say.
pub(super) async fn created<O: GroupOwner, P>(
    request: AdminRequest<P>,
    owner: O,
    body: GroupRepresentation,
    parent: Option<Group>,
) -> Result<(StatusCode, Json<GroupRepresentation>), AdminError> {
    let base = owner.group(GroupId::generate(), request.context(), body.name.clone());
    let described = body.apply(base);
    let group = match parent {
        Some(parent) => request.realm.subgroup_attributes.of_new(described, &parent),
        None => described,
    };
    let group = request.tx.groups().create(group).await?;
    let path = request
        .tx
        .groups()
        .path(request.context(), group.id)
        .await?;
    let representation = GroupRepresentation::from(&group).with_path(path);
    let id = group.id.to_string();
    let change = Change::create(
        AdminResource::Group,
        &owner_path(&owner, &[segment::GROUPS, &id]),
    )
    .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

/// Renames or moves the group; moving it below itself or a descendant is a conflict.
pub(super) async fn update<O: GroupOwner>(
    request: AdminRequest<O::ManageOne>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<GroupPath>,
    precondition: Precondition,
    Body(body): Body<GroupRepresentation>,
) -> Result<Versioned<GroupRepresentation>, AdminError> {
    let owner = O::load(&request, owner).await?;
    let existing = find(&request, &owner, path.group).await?;
    let current_path = request
        .tx
        .groups()
        .path(request.context(), existing.id)
        .await?;
    precondition.check(&GroupRepresentation::from(&existing).with_path(current_path))?;
    check_parent(&request, &owner, &body).await?;
    if body.parent_id != existing.parent_id {
        let destination = owner.guard(request.context(), body.parent_id);
        request
            .require(<O::ManageOne as Permission>::ACTIONS, destination)
            .await?;
        let parents: Vec<GroupId> = existing
            .parent_id
            .into_iter()
            .chain(body.parent_id)
            .collect();
        request.may_hand_out_groups(parents.iter().copied()).await?;
        request.may_supervise_groups(parents).await?;
    }
    let group = request.tx.groups().update(body.apply(existing)).await?;
    let group_path = request
        .tx
        .groups()
        .path(request.context(), group.id)
        .await?;
    let representation = GroupRepresentation::from(&group).with_path(group_path);
    let id = group.id.to_string();
    let change = Change::update(
        AdminResource::Group,
        &owner_path(&owner, &[segment::GROUPS, &id]),
    )
    .with_representation(&representation);
    request.commit([change]).await?;
    Versioned::new(representation)
}

/// Also deletes subgroups and memberships.
pub(super) async fn remove<O: GroupOwner>(
    request: AdminRequest<O::ManageOne>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<GroupPath>,
) -> Result<StatusCode, AdminError> {
    let owner = O::load(&request, owner).await?;
    let group = find(&request, &owner, path.group).await?;
    let subtree = group_subtree(request.tx.as_ref(), request.context(), group.id).await?;
    request.may_hand_out_groups(subtree.iter().copied()).await?;
    request.may_supervise_groups(subtree).await?;
    request
        .tx
        .groups()
        .delete(request.context(), group.id)
        .await?;
    let id = group.id.to_string();
    let change = Change::delete(
        AdminResource::Group,
        &owner_path(&owner, &[segment::GROUPS, &id]),
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
