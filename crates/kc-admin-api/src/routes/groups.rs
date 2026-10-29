use axum::Json;
use axum::http::StatusCode;
use futures::future::{self, BoxFuture};
use futures::{StreamExt, TryStreamExt, stream};
use kc_core::group_subtree;
use kc_model::validation::Refused;
use kc_model::vocabulary::separator::GROUP_PATH;
use kc_model::{AdminResource, EntityKind, Group, GroupId, Invalid};
use kc_storage::{GroupParent, Page};
use schemars::JsonSchema;
use serde::Deserialize;

use super::group_owners::{GroupOwner, owner_path, owner_route};
use super::roles::{RolePath, find_any as find_role};
use crate::api::{Api, Doc, get, put};
use crate::error::AdminError;
use crate::extract::{Body, Ids, Params};
use crate::paging::{PageParams, Paged};
use crate::representation::{GroupRepresentation, RoleRepresentation, UserRepresentation};
use crate::request::{AdminRequest, Authority, Change, Permission};
use crate::version::{Precondition, Versioned};
use crate::vocabulary::{capture, field, segment};

#[derive(Debug, Deserialize, JsonSchema)]
pub(super) struct GroupPath {
    pub(super) group: GroupId,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct PathLookup {
    /// `/`-separated names from the root; leading and doubled slashes are ignored.
    path: String,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct GroupFilter {
    /// Case-insensitive substring of the name.
    search: Option<String>,
}

pub(super) fn routes<O: GroupOwner>() -> Api {
    let group =
        |rest: &[&str]| owner_route::<O>(&[&[segment::GROUPS, capture::GROUP], rest].concat());
    Api::new(O::TAG)
        .route(
            &owner_route::<O>(&[segment::GROUP_BY_PATH, capture::PATH]),
            get(
                by_path::<O>,
                Doc::new("Read a group by its path").ok::<GroupRepresentation>(),
            ),
        )
        .route(
            &owner_route::<O>(&[segment::GROUPS]),
            get(
                list::<O>,
                Doc::new("List or search top-level groups")
                    .query::<GroupFilter>()
                    .query::<PageParams>()
                    .ok::<Paged<GroupRepresentation>>(),
            )
            .post(
                create::<O>,
                Doc::new("Create a group")
                    .body::<GroupRepresentation>()
                    .created::<GroupRepresentation>(),
            ),
        )
        .route(
            &group(&[]),
            get(
                read::<O>,
                Doc::new("Read a group")
                    .ok::<GroupRepresentation>()
                    .versioned(),
            )
            .put(
                update::<O>,
                Doc::new("Update or move a group")
                    .body::<GroupRepresentation>()
                    .ok::<GroupRepresentation>()
                    .versioned(),
            )
            .delete(
                remove::<O>,
                Doc::new("Delete a group with its subgroups").no_content(),
            ),
        )
        .route(
            &group(&[segment::CHILDREN]),
            get(
                children::<O>,
                Doc::new("List a group's subgroups")
                    .query::<GroupFilter>()
                    .query::<PageParams>()
                    .ok::<Paged<GroupRepresentation>>(),
            )
            .post(
                create_child::<O>,
                Doc::new("Create a subgroup")
                    .body::<GroupRepresentation>()
                    .created::<GroupRepresentation>(),
            ),
        )
        .route(
            &group(&[segment::MEMBERS]),
            get(
                members::<O>,
                Doc::new("List a group's members")
                    .query::<PageParams>()
                    .ok::<Paged<UserRepresentation>>(),
            ),
        )
        .route(
            &group(&[segment::ROLE_MAPPINGS]),
            get(
                role_mappings::<O>,
                Doc::new("List the roles granted to the group").ok::<Vec<RoleRepresentation>>(),
            ),
        )
        .route(
            &group(&[segment::ROLE_MAPPINGS, capture::ROLE]),
            put(
                grant_role::<O>,
                Doc::new("Grant a role to the group").no_content(),
            )
            .delete(
                revoke_role::<O>,
                Doc::new("Revoke a role from the group").no_content(),
            ),
        )
}

/// The group `id` of `owner`.
pub(super) async fn find<O: GroupOwner, P>(
    request: &AdminRequest<P>,
    owner: &O,
    id: GroupId,
) -> Result<Group, AdminError> {
    request
        .tx
        .groups()
        .get(request.context(), id)
        .await?
        .filter(|group| owner.owns(group))
        .ok_or_else(AdminError::not_found)
}

/// Fails unless the parent a representation names is a group of `owner`.
async fn check_parent<O: GroupOwner, P>(
    request: &AdminRequest<P>,
    owner: &O,
    body: &GroupRepresentation,
) -> Result<Option<Group>, AdminError> {
    match body.parent_id {
        None => Ok(None),
        Some(parent) => find(request, owner, parent).await.map(Some).map_err(|_| {
            AdminError::validation(vec![Refused::new(
                field::PARENT_ID,
                Invalid::Unknown {
                    kind: EntityKind::Group,
                },
            )])
        }),
    }
}

/// The group at a path such as `engineering/backend`, with its path.
async fn by_path<O: GroupOwner>(
    request: AdminRequest<O::View>,
    Ids(owner): Ids<O::Path>,
    Ids(lookup): Ids<PathLookup>,
) -> Result<Json<GroupRepresentation>, AdminError> {
    let owner = O::load(&request, owner).await?;
    let names: Vec<&str> = lookup
        .path
        .split(GROUP_PATH)
        .filter(|name| !name.is_empty())
        .collect();
    let group = descend(&request, owner.root(), &names)
        .await?
        .ok_or_else(AdminError::not_found)?;
    request.close().await?;
    let path = names
        .iter()
        .flat_map(|name| [GROUP_PATH.to_string(), (*name).to_owned()])
        .collect();
    Ok(Json(
        GroupRepresentation::from(&group).with_path(Some(path)),
    ))
}

/// The group `names` lead to from `parent`, one name per level.
fn descend<'a, P: Send + Sync>(
    request: &'a AdminRequest<P>,
    parent: GroupParent,
    names: &'a [&'a str],
) -> BoxFuture<'a, Result<Option<Group>, AdminError>> {
    Box::pin(async move {
        let Some((name, rest)) = names.split_first() else {
            return Ok(None);
        };
        let found = request
            .tx
            .groups()
            .list_children(request.context(), parent, Some(name), Page::ALL)
            .await?
            .into_iter()
            .find(|group| group.name.as_str() == *name);
        match found {
            Some(group) if !rest.is_empty() => {
                descend(request, GroupParent::Group(group.id), rest).await
            }
            found => Ok(found),
        }
    })
}

async fn list<O: GroupOwner>(
    request: AdminRequest<O::View>,
    Ids(owner): Ids<O::Path>,
    Params(filter): Params<GroupFilter>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<GroupRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let owner = O::load(&request, owner).await?;
    let groups = request
        .tx
        .groups()
        .list_children(
            request.context(),
            owner.root(),
            filter.search.as_deref(),
            paging.probe(),
        )
        .await?;
    request.close().await?;
    Ok(Json(
        paging.finish(groups, |group| GroupRepresentation::from(&group)),
    ))
}

async fn create<O: GroupOwner>(
    request: AdminRequest<O::Manage>,
    Ids(owner): Ids<O::Path>,
    Body(body): Body<GroupRepresentation>,
) -> Result<(StatusCode, Json<GroupRepresentation>), AdminError> {
    let owner = O::load(&request, owner).await?;
    let parent = check_parent(&request, &owner, &body).await?;
    created(request, owner, body, parent).await
}

/// A subgroup of the group the path names, whatever parent the body names.
async fn create_child<O: GroupOwner>(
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
async fn created<O: GroupOwner, P>(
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

async fn read<O: GroupOwner>(
    request: AdminRequest<O::ViewOne>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<GroupPath>,
) -> Result<Versioned<GroupRepresentation>, AdminError> {
    let owner = O::load(&request, owner).await?;
    let group = find(&request, &owner, path.group).await?;
    let group_path = request
        .tx
        .groups()
        .path(request.context(), group.id)
        .await?;
    request.close().await?;
    Versioned::new(GroupRepresentation::from(&group).with_path(group_path))
}

/// Renames or moves the group; moving it below itself or a descendant is a conflict.
async fn update<O: GroupOwner>(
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
async fn remove<O: GroupOwner>(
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

/// Admins acting through fine-grained permissions get the subgroups they may view, so a page
/// may hold fewer than `max`.
async fn children<O: GroupOwner>(
    request: AdminRequest<O::ViewOne>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<GroupPath>,
    Params(filter): Params<GroupFilter>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<GroupRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let owner = O::load(&request, owner).await?;
    let group = find(&request, &owner, path.group).await?;
    let children = request
        .tx
        .groups()
        .list_children(
            request.context(),
            GroupParent::Group(group.id),
            filter.search.as_deref(),
            paging.probe(),
        )
        .await?;
    let Paged { items, next } = paging.finish(children, |child| child);
    let visible = visible(&request, &owner, items).await?;
    request.close().await?;
    Ok(Json(Paged {
        items: visible.iter().map(GroupRepresentation::from).collect(),
        next,
    }))
}

/// Those of `groups` the request's actor may view.
async fn visible<O: GroupOwner>(
    request: &AdminRequest<O::ViewOne>,
    owner: &O,
    groups: Vec<Group>,
) -> Result<Vec<Group>, AdminError> {
    if request.authority == Authority::Roles {
        return Ok(groups);
    }
    stream::iter(groups)
        .then(|group| async move {
            let target = owner.guard(request.context(), Some(group.id));
            let viewable = request
                .may(<O::ViewOne as Permission>::ACTIONS, target)
                .await?;
            Ok::<_, AdminError>(viewable.then_some(group))
        })
        .try_filter_map(|group| future::ready(Ok(group)))
        .try_collect()
        .await
}

/// Direct members, sorted by username.
async fn members<O: GroupOwner>(
    request: AdminRequest<O::View>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<GroupPath>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<UserRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let owner = O::load(&request, owner).await?;
    let group = find(&request, &owner, path.group).await?;
    let members = request
        .tx
        .users()
        .group_members(request.context(), group.id, paging.probe())
        .await?;
    let page = paging.finish(members, |member| {
        UserRepresentation::of(&member, &request.realm)
    });
    request.close().await?;
    Ok(Json(page))
}

/// Roles granted to members of the group and of its subgroups.
async fn role_mappings<O: GroupOwner>(
    request: AdminRequest<O::ViewOne>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<GroupPath>,
) -> Result<Json<Vec<RoleRepresentation>>, AdminError> {
    let owner = O::load(&request, owner).await?;
    let group = find(&request, &owner, path.group).await?;
    let roles = request
        .tx
        .roles()
        .get_many(request.context(), &group.role_mappings)
        .await?;
    request.close().await?;
    Ok(Json(roles.iter().map(RoleRepresentation::from).collect()))
}

/// Idempotent.
async fn grant_role<O: GroupOwner>(
    request: AdminRequest<O::MapRoles>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<GroupPath>,
    Ids(role): Ids<RolePath>,
) -> Result<StatusCode, AdminError> {
    let owner = O::load(&request, owner).await?;
    let group = find(&request, &owner, path.group).await?;
    let role = find_role(&request, role.role).await?;
    request.may_hand_out([role.id]).await?;
    request.may_supervise([role.id]).await?;
    let (group_id, role_id) = (group.id.to_string(), role.id.to_string());
    request
        .tx
        .groups()
        .update(group.with_roles([role.id]))
        .await?;
    let change = Change::create(
        AdminResource::RoleMapping,
        &owner_path(
            &owner,
            &[segment::GROUPS, &group_id, segment::ROLE_MAPPINGS, &role_id],
        ),
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_role<O: GroupOwner>(
    request: AdminRequest<O::MapRoles>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<GroupPath>,
    Ids(role): Ids<RolePath>,
) -> Result<StatusCode, AdminError> {
    let owner = O::load(&request, owner).await?;
    let group = find(&request, &owner, path.group).await?;
    if !group.role_mappings.contains(&role.role) {
        return Err(AdminError::not_found());
    }
    request.may_hand_out([role.role]).await?;
    request.may_supervise([role.role]).await?;
    let (group_id, role_id) = (group.id.to_string(), role.role.to_string());
    let role_mappings = group
        .role_mappings
        .iter()
        .copied()
        .filter(|mapped| *mapped != role.role)
        .collect();
    request
        .tx
        .groups()
        .update(Group {
            role_mappings,
            ..group
        })
        .await?;
    let change = Change::delete(
        AdminResource::RoleMapping,
        &owner_path(
            &owner,
            &[segment::GROUPS, &group_id, segment::ROLE_MAPPINGS, &role_id],
        ),
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
