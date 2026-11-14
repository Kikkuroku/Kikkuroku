use axum::Json;
use axum::http::StatusCode;
use kc_model::{AdminResource, Role, RoleId};

use crate::error::AdminError;
use crate::extract::{Body, Ids, Params};
use crate::paging::{PageParams, Paged};
use crate::representation::{GroupRepresentation, RoleRepresentation, UserRepresentation};
use crate::request::{AdminRequest, Change, ViewUsers};
use crate::version::{Precondition, Versioned};
use crate::violation::Refusal;

use super::{Owner, RoleFilter, RolePath, find, is_protected, role_path};

pub(super) async fn list<O: Owner>(
    request: AdminRequest<O::View>,
    Ids(owner): Ids<O::Path>,
    Params(filter): Params<RoleFilter>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<RoleRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let container = O::container(&request, owner).await?;
    let roles = request
        .tx
        .roles()
        .list(
            request.context(),
            container,
            filter.search.as_deref(),
            paging.probe(),
        )
        .await?;
    request.close().await?;
    Ok(Json(
        paging.finish(roles, |role| RoleRepresentation::from(&role)),
    ))
}

pub(super) async fn create<O: Owner>(
    request: AdminRequest<O::Manage>,
    Ids(owner): Ids<O::Path>,
    Body(body): Body<RoleRepresentation>,
) -> Result<(StatusCode, Json<RoleRepresentation>), AdminError> {
    let container = O::container(&request, owner).await?;
    let base = Role::new(
        RoleId::generate(),
        request.context(),
        container,
        body.name.clone(),
    );
    let role = request.tx.roles().create(body.apply(base)).await?;
    let representation = RoleRepresentation::from(&role);
    let change = Change::create(AdminResource::Role, &role_path(&role, &[]))
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

pub(super) async fn read<O: Owner>(
    request: AdminRequest<O::View>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<RolePath>,
) -> Result<Versioned<RoleRepresentation>, AdminError> {
    let container = O::container(&request, owner).await?;
    let role = find(&request, container, path.role).await?;
    request.close().await?;
    Versioned::new(RoleRepresentation::from(&role))
}

/// The users the role is granted to directly, sorted by username.
pub(super) async fn users<O: Owner>(
    request: AdminRequest<ViewUsers>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<RolePath>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<UserRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let container = O::container(&request, owner).await?;
    let role = find(&request, container, path.role).await?;
    let holders = request
        .tx
        .users()
        .users_with_role(request.context(), role.id, paging.probe())
        .await?;
    let page = paging.finish(holders, |user| {
        UserRepresentation::of(&user, &request.realm)
    });
    request.close().await?;
    Ok(Json(page))
}

/// Groups of the realm and of its organizations, by name.
pub(super) async fn groups<O: Owner>(
    request: AdminRequest<ViewUsers>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<RolePath>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<GroupRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let container = O::container(&request, owner).await?;
    let role = find(&request, container, path.role).await?;
    let holders = request
        .tx
        .groups()
        .groups_with_role(request.context(), role.id, paging.probe())
        .await?;
    request.close().await?;
    Ok(Json(paging.finish(holders, |group| {
        GroupRepresentation::from(&group)
    })))
}

pub(super) async fn update<O: Owner>(
    request: AdminRequest<O::Manage>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<RolePath>,
    precondition: Precondition,
    Body(body): Body<RoleRepresentation>,
) -> Result<Versioned<RoleRepresentation>, AdminError> {
    let container = O::container(&request, owner).await?;
    let existing = find(&request, container, path.role).await?;
    precondition.check(&RoleRepresentation::from(&existing))?;
    if body.name != existing.name && is_protected(&request, &existing).await? {
        return Err(AdminError::conflict(&Refusal::BuiltIn));
    }
    let role = request.tx.roles().update(body.apply(existing)).await?;
    let representation = RoleRepresentation::from(&role);
    let change = Change::update(AdminResource::Role, &role_path(&role, &[]))
        .with_representation(&representation);
    request.commit([change]).await?;
    Versioned::new(representation)
}

/// Also removes the role from composites, role and scope mappings.
pub(super) async fn remove<O: Owner>(
    request: AdminRequest<O::Manage>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<RolePath>,
) -> Result<StatusCode, AdminError> {
    let container = O::container(&request, owner).await?;
    let existing = find(&request, container, path.role).await?;
    if is_protected(&request, &existing).await? {
        return Err(AdminError::conflict(&Refusal::BuiltIn));
    }
    request
        .tx
        .roles()
        .delete(request.context(), existing.id)
        .await?;
    let change = Change::delete(AdminResource::Role, &role_path(&existing, &[]));
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
