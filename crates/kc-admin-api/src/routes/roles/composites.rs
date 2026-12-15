use axum::Json;
use axum::http::StatusCode;
use kc_model::{AdminResource, Role, RoleId};

use crate::error::AdminError;
use crate::extract::Ids;
use crate::representation::RoleRepresentation;
use crate::request::{AdminRequest, Change};
use crate::vocabulary::segment;

use super::{CompositePath, Owner, RolePath, find, find_any, is_protected, role_path};

/// The roles the role directly contains.
pub(super) async fn composites<O: Owner>(
    request: AdminRequest<O::View>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<RolePath>,
) -> Result<Json<Vec<RoleRepresentation>>, AdminError> {
    let container = O::container(&request, owner).await?;
    let role = find(&request, container, path.role).await?;
    let composites = request
        .tx
        .roles()
        .get_many(request.context(), &role.composites)
        .await?;
    request.close().await?;
    Ok(Json(
        composites.iter().map(RoleRepresentation::from).collect(),
    ))
}

/// Fails unless the actor may make `member` a composite of `role` or take it out: the change
/// reaches every holder of `role` like a grant and every client whose role scope holds `role`,
/// and what the protected roles contain is for realm admins.
async fn may_compose<P>(
    request: &AdminRequest<P>,
    role: &Role,
    member: RoleId,
) -> Result<(), AdminError> {
    request.may_carry([member]).await?;
    request.may_supervise([member]).await?;
    if is_protected(request, role).await? {
        request.only_realm_admins()?;
    }
    Ok(())
}

/// Idempotent; the contained role may belong to the realm or to any client.
pub(super) async fn add_composite<O: Owner>(
    request: AdminRequest<O::Manage>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<RolePath>,
    Ids(composite): Ids<CompositePath>,
) -> Result<StatusCode, AdminError> {
    let container = O::container(&request, owner).await?;
    let role = find(&request, container, path.role).await?;
    let member = find_any(&request, composite.composite).await?;
    may_compose(&request, &role, member.id).await?;
    let id = member.id.to_string();
    let change = Change::create(
        AdminResource::Role,
        &role_path(&role, &[segment::COMPOSITES, &id]),
    );
    request
        .tx
        .roles()
        .update(role.with_composites([member.id]))
        .await?;
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn remove_composite<O: Owner>(
    request: AdminRequest<O::Manage>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<RolePath>,
    Ids(composite): Ids<CompositePath>,
) -> Result<StatusCode, AdminError> {
    let container = O::container(&request, owner).await?;
    let role = find(&request, container, path.role).await?;
    if !role.composites.contains(&composite.composite) {
        return Err(AdminError::not_found());
    }
    may_compose(&request, &role, composite.composite).await?;
    let id = composite.composite.to_string();
    let change = Change::delete(
        AdminResource::Role,
        &role_path(&role, &[segment::COMPOSITES, &id]),
    );
    let composites = role
        .composites
        .iter()
        .copied()
        .filter(|contained| *contained != composite.composite)
        .collect();
    request
        .tx
        .roles()
        .update(Role { composites, ..role })
        .await?;
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
