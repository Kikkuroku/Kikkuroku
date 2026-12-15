use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use axum::http::StatusCode;
use kc_core::{RoleSource, effective_roles, role_origins};
use kc_federation::{GrantChange, GrantRef, RoleRef};
use kc_model::{AdminResource, Group, GroupId, RoleId};

use super::super::roles::{RolePath, find_any as find_role};
use crate::error::AdminError;
use crate::extract::Ids;
use crate::representation::{HeldRoleRepresentation, RoleOriginRepresentation, RoleRepresentation};
use crate::request::{AdminRequest, Change, MapUserRoles, ViewUser};
use crate::vocabulary::segment;

use super::federation::provider_grant;
use super::{UserPath, find};

/// Roles granted directly.
pub(super) async fn role_mappings(
    request: AdminRequest<ViewUser>,
    Ids(path): Ids<UserPath>,
) -> Result<Json<Vec<RoleRepresentation>>, AdminError> {
    let user = find(&request, path.user).await?;
    let ids = request
        .tx
        .users()
        .role_mappings(request.context(), user.id)
        .await?;
    let roles = request.tx.roles().get_many(request.context(), &ids).await?;
    request.close().await?;
    Ok(Json(roles.iter().map(RoleRepresentation::from).collect()))
}

/// Direct roles, roles of the user's groups and the realm's default role, with composites.
pub(super) async fn effective_role_mappings(
    request: AdminRequest<ViewUser>,
    Ids(path): Ids<UserPath>,
) -> Result<Json<Vec<RoleRepresentation>>, AdminError> {
    let user = find(&request, path.user).await?;
    let ids = effective_roles(request.tx.as_ref(), request.context(), user.id).await?;
    let roles = request.tx.roles().get_many(request.context(), &ids).await?;
    request.close().await?;
    Ok(Json(roles.iter().map(RoleRepresentation::from).collect()))
}

/// The effective roles, each with the ways the user holds it.
pub(super) async fn effective_role_origins(
    request: AdminRequest<ViewUser>,
    Ids(path): Ids<UserPath>,
) -> Result<Json<Vec<HeldRoleRepresentation>>, AdminError> {
    let user = find(&request, path.user).await?;
    let ctx = request.context();
    let origins = role_origins(request.tx.as_ref(), ctx, user.id).await?;
    let held: BTreeSet<RoleId> = origins.keys().copied().collect();
    let roles = request.tx.roles().get_many(ctx, &held).await?;
    let groups: BTreeSet<GroupId> = origins
        .values()
        .flatten()
        .filter_map(|origin| match origin.source {
            RoleSource::Group(group) => Some(group),
            RoleSource::Direct | RoleSource::Default => None,
        })
        .collect();
    let groups: BTreeMap<GroupId, Group> = request
        .tx
        .groups()
        .get_many(ctx, &groups)
        .await?
        .into_iter()
        .map(|group| (group.id, group))
        .collect();
    request.close().await?;
    Ok(Json(
        roles
            .iter()
            .map(|role| HeldRoleRepresentation {
                role: RoleRepresentation::from(role),
                origins: origins
                    .get(&role.id)
                    .into_iter()
                    .flatten()
                    .map(|origin| RoleOriginRepresentation::of(origin, &groups))
                    .collect(),
            })
            .collect(),
    ))
}

/// Idempotent.
pub(super) async fn grant_role(
    request: AdminRequest<MapUserRoles>,
    Ids(path): Ids<UserPath>,
    Ids(role): Ids<RolePath>,
) -> Result<StatusCode, AdminError> {
    let user = find(&request, path.user).await?;
    let role = find_role(&request, role.role).await?;
    if user.is_service_account() {
        request.may_carry([role.id]).await?;
    } else {
        request.may_hand_out([role.id]).await?;
    }
    request.may_supervise([role.id]).await?;
    let granted = GrantChange::Grant(GrantRef::Role(RoleRef::Id(role.id)));
    match provider_grant(&request, &user, granted).await? {
        Some(owner) => {
            request
                .tx
                .users()
                .grant_role_through(request.context(), user.id, role.id, &owner)
                .await?;
        }
        None => {
            request
                .tx
                .users()
                .grant_role(request.context(), user.id, role.id)
                .await?;
        }
    }
    let (user_id, role_id) = (user.id.to_string(), role.id.to_string());
    let change = Change::create(
        AdminResource::RoleMapping,
        &[segment::USERS, &user_id, segment::ROLE_MAPPINGS, &role_id],
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn revoke_role(
    request: AdminRequest<MapUserRoles>,
    Ids(path): Ids<UserPath>,
    Ids(role): Ids<RolePath>,
) -> Result<StatusCode, AdminError> {
    let user = find(&request, path.user).await?;
    request.may_hand_out([role.role]).await?;
    request.may_supervise([role.role]).await?;
    let revoked = GrantChange::Revoke(GrantRef::Role(RoleRef::Id(role.role)));
    provider_grant(&request, &user, revoked).await?;
    if !request
        .tx
        .users()
        .revoke_role(request.context(), user.id, role.role)
        .await?
    {
        return Err(AdminError::not_found());
    }
    let (user_id, role_id) = (user.id.to_string(), role.role.to_string());
    let change = Change::delete(
        AdminResource::RoleMapping,
        &[segment::USERS, &user_id, segment::ROLE_MAPPINGS, &role_id],
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
