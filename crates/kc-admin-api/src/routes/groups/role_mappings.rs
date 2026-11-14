use axum::Json;
use axum::http::StatusCode;
use kc_model::{AdminResource, Group};

use super::super::group_owners::{GroupOwner, owner_path};
use super::super::roles::{RolePath, find_any as find_role};
use crate::error::AdminError;
use crate::extract::Ids;
use crate::representation::RoleRepresentation;
use crate::request::{AdminRequest, Change};
use crate::vocabulary::segment;

use super::{GroupPath, find};

/// Roles granted to members of the group and of its subgroups.
pub(super) async fn role_mappings<O: GroupOwner>(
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
pub(super) async fn grant_role<O: GroupOwner>(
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

pub(super) async fn revoke_role<O: GroupOwner>(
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
