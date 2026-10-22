use axum::Json;
use axum::http::StatusCode;
use futures::future::BoxFuture;
use kc_model::vocabulary::separator::GROUP_PATH;
use kc_model::{AdminResource, Group, GroupId};
use kc_storage::{GroupParent, Page};
use schemars::JsonSchema;
use serde::Deserialize;

use super::realm_route;
use super::roles::{RolePath, find_any as find_role};
use crate::api::{Api, Doc, get, put};
use crate::error::{AdminError, FieldError};
use crate::extract::{Body, Ids, Params};
use crate::paging::{PageParams, Paged};
use crate::representation::{GroupRepresentation, RoleRepresentation, UserRepresentation};
use crate::request::{AdminRequest, Change, ManageUsers, ViewUsers};
use crate::vocabulary::{capture, field, segment, tag};

const UNKNOWN_PARENT: &str = "unknown group";

#[derive(Debug, Deserialize, JsonSchema)]
pub(super) struct GroupPath {
    pub(super) group: GroupId,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct PathLookup {
    /// `/`-separated names from the root; leading and doubled slashes are ignored.
    path: String,
}

/// The realm group at a path such as `engineering/backend`, with its path.
async fn by_path(
    request: AdminRequest<ViewUsers>,
    Ids(lookup): Ids<PathLookup>,
) -> Result<Json<GroupRepresentation>, AdminError> {
    let names: Vec<&str> = lookup
        .path
        .split(GROUP_PATH)
        .filter(|name| !name.is_empty())
        .collect();
    let group = descend(&request, GroupParent::Realm, &names)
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

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct GroupFilter {
    /// Case-insensitive substring of the name.
    search: Option<String>,
}

pub(super) fn routes() -> Api {
    let group = |rest: &[&str]| realm_route(&[&[segment::GROUPS, capture::GROUP], rest].concat());
    Api::new(tag::GROUPS)
        .route(
            &realm_route(&[segment::GROUP_BY_PATH, capture::PATH]),
            get(
                by_path,
                Doc::new("Read a group by its path").ok::<GroupRepresentation>(),
            ),
        )
        .route(
            &realm_route(&[segment::GROUPS]),
            get(
                list,
                Doc::new("List or search top-level groups")
                    .query::<GroupFilter>()
                    .query::<PageParams>()
                    .ok::<Paged<GroupRepresentation>>(),
            )
            .post(
                create,
                Doc::new("Create a group")
                    .body::<GroupRepresentation>()
                    .created::<GroupRepresentation>(),
            ),
        )
        .route(
            &group(&[]),
            get(read, Doc::new("Read a group").ok::<GroupRepresentation>())
                .put(
                    update,
                    Doc::new("Update or move a group")
                        .body::<GroupRepresentation>()
                        .ok::<GroupRepresentation>(),
                )
                .delete(
                    remove,
                    Doc::new("Delete a group with its subgroups").no_content(),
                ),
        )
        .route(
            &group(&[segment::CHILDREN]),
            get(
                children,
                Doc::new("List a group's subgroups")
                    .query::<GroupFilter>()
                    .query::<PageParams>()
                    .ok::<Paged<GroupRepresentation>>(),
            ),
        )
        .route(
            &group(&[segment::MEMBERS]),
            get(
                members,
                Doc::new("List a group's members")
                    .query::<PageParams>()
                    .ok::<Paged<UserRepresentation>>(),
            ),
        )
        .route(
            &group(&[segment::ROLE_MAPPINGS]),
            get(
                role_mappings,
                Doc::new("List the roles granted to the group").ok::<Vec<RoleRepresentation>>(),
            ),
        )
        .route(
            &group(&[segment::ROLE_MAPPINGS, capture::ROLE]),
            put(
                grant_role,
                Doc::new("Grant a role to the group").no_content(),
            )
            .delete(
                revoke_role,
                Doc::new("Revoke a role from the group").no_content(),
            ),
        )
}

/// The realm group `id`; organization groups are managed with their organization.
pub(super) async fn find<P>(request: &AdminRequest<P>, id: GroupId) -> Result<Group, AdminError> {
    request
        .tx
        .groups()
        .get(request.context(), id)
        .await?
        .filter(|group| group.organization_id.is_none())
        .ok_or_else(AdminError::not_found)
}

/// Fails unless the parent a representation names is a realm group.
async fn check_parent<P>(
    request: &AdminRequest<P>,
    body: &GroupRepresentation,
) -> Result<(), AdminError> {
    match body.parent_id {
        None => Ok(()),
        Some(parent) => find(request, parent).await.map(|_| ()).map_err(|_| {
            AdminError::validation(vec![FieldError::new(field::PARENT_ID, UNKNOWN_PARENT)])
        }),
    }
}

async fn list(
    request: AdminRequest<ViewUsers>,
    Params(filter): Params<GroupFilter>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<GroupRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let groups = request
        .tx
        .groups()
        .list_children(
            request.context(),
            GroupParent::Realm,
            filter.search.as_deref(),
            paging.probe(),
        )
        .await?;
    request.close().await?;
    Ok(Json(
        paging.finish(groups, |group| GroupRepresentation::from(&group)),
    ))
}

async fn create(
    request: AdminRequest<ManageUsers>,
    Body(body): Body<GroupRepresentation>,
) -> Result<(StatusCode, Json<GroupRepresentation>), AdminError> {
    check_parent(&request, &body).await?;
    let base = Group::new(GroupId::generate(), request.context(), body.name.clone());
    let group = request.tx.groups().create(body.apply(base)).await?;
    let path = request
        .tx
        .groups()
        .path(request.context(), group.id)
        .await?;
    let representation = GroupRepresentation::from(&group).with_path(path);
    let id = group.id.to_string();
    let change = Change::create(AdminResource::Group, &[segment::GROUPS, &id])
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

async fn read(
    request: AdminRequest<ViewUsers>,
    Ids(path): Ids<GroupPath>,
) -> Result<Json<GroupRepresentation>, AdminError> {
    let group = find(&request, path.group).await?;
    let group_path = request
        .tx
        .groups()
        .path(request.context(), group.id)
        .await?;
    request.close().await?;
    Ok(Json(
        GroupRepresentation::from(&group).with_path(group_path),
    ))
}

/// Renames or moves the group; moving it below itself or a descendant is a conflict.
async fn update(
    request: AdminRequest<ManageUsers>,
    Ids(path): Ids<GroupPath>,
    Body(body): Body<GroupRepresentation>,
) -> Result<Json<GroupRepresentation>, AdminError> {
    let existing = find(&request, path.group).await?;
    check_parent(&request, &body).await?;
    let group = request.tx.groups().update(body.apply(existing)).await?;
    let group_path = request
        .tx
        .groups()
        .path(request.context(), group.id)
        .await?;
    let representation = GroupRepresentation::from(&group).with_path(group_path);
    let id = group.id.to_string();
    let change = Change::update(AdminResource::Group, &[segment::GROUPS, &id])
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok(Json(representation))
}

/// Also deletes subgroups and memberships.
async fn remove(
    request: AdminRequest<ManageUsers>,
    Ids(path): Ids<GroupPath>,
) -> Result<StatusCode, AdminError> {
    let group = find(&request, path.group).await?;
    request
        .tx
        .groups()
        .delete(request.context(), group.id)
        .await?;
    let id = group.id.to_string();
    let change = Change::delete(AdminResource::Group, &[segment::GROUPS, &id]);
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn children(
    request: AdminRequest<ViewUsers>,
    Ids(path): Ids<GroupPath>,
    Params(filter): Params<GroupFilter>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<GroupRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let group = find(&request, path.group).await?;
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
    request.close().await?;
    Ok(Json(paging.finish(children, |child| {
        GroupRepresentation::from(&child)
    })))
}

/// Direct members, sorted by username.
async fn members(
    request: AdminRequest<ViewUsers>,
    Ids(path): Ids<GroupPath>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<UserRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let group = find(&request, path.group).await?;
    let members = request
        .tx
        .users()
        .group_members(request.context(), group.id, paging.probe())
        .await?;
    request.close().await?;
    Ok(Json(paging.finish(members, |member| {
        UserRepresentation::from(&member)
    })))
}

/// Roles granted to members of the group and of its subgroups.
async fn role_mappings(
    request: AdminRequest<ViewUsers>,
    Ids(path): Ids<GroupPath>,
) -> Result<Json<Vec<RoleRepresentation>>, AdminError> {
    let group = find(&request, path.group).await?;
    let roles = request
        .tx
        .roles()
        .get_many(request.context(), &group.role_mappings)
        .await?;
    request.close().await?;
    Ok(Json(roles.iter().map(RoleRepresentation::from).collect()))
}

/// Idempotent.
async fn grant_role(
    request: AdminRequest<ManageUsers>,
    Ids(path): Ids<GroupPath>,
    Ids(role): Ids<RolePath>,
) -> Result<StatusCode, AdminError> {
    let group = find(&request, path.group).await?;
    let role = find_role(&request, role.role).await?;
    let (group_id, role_id) = (group.id.to_string(), role.id.to_string());
    request
        .tx
        .groups()
        .update(group.with_roles([role.id]))
        .await?;
    let change = Change::create(
        AdminResource::RoleMapping,
        &[segment::GROUPS, &group_id, segment::ROLE_MAPPINGS, &role_id],
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_role(
    request: AdminRequest<ManageUsers>,
    Ids(path): Ids<GroupPath>,
    Ids(role): Ids<RolePath>,
) -> Result<StatusCode, AdminError> {
    let group = find(&request, path.group).await?;
    if !group.role_mappings.contains(&role.role) {
        return Err(AdminError::not_found());
    }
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
        &[segment::GROUPS, &group_id, segment::ROLE_MAPPINGS, &role_id],
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
