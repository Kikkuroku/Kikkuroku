use axum::Json;
use axum::http::StatusCode;
use kc_model::{AdminResource, Role};

use crate::error::AdminError;
use crate::extract::Ids;
use crate::representation::RoleRepresentation;
use crate::request::{AdminRequest, AdministerRealm, Change};
use crate::vocabulary::segment;

use super::{Owner, RolePath, SupervisedPath, find, find_any, role_path};

/// The roles the role supervises directly; those supervise others in turn.
pub(super) async fn supervised<O: Owner>(
    request: AdminRequest<O::View>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<RolePath>,
) -> Result<Json<Vec<RoleRepresentation>>, AdminError> {
    let container = O::container(&request, owner).await?;
    let role = find(&request, container, path.role).await?;
    let supervised = request
        .tx
        .roles()
        .get_many(request.context(), &role.supervises)
        .await?;
    request.close().await?;
    Ok(Json(
        supervised.iter().map(RoleRepresentation::from).collect(),
    ))
}

/// Idempotent; the supervised role may belong to the realm or to any client, the role itself
/// included.
pub(super) async fn supervise<O: Owner>(
    request: AdminRequest<AdministerRealm>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<RolePath>,
    Ids(link): Ids<SupervisedPath>,
) -> Result<StatusCode, AdminError> {
    let container = O::container(&request, owner).await?;
    let role = find(&request, container, path.role).await?;
    let member = find_any(&request, link.supervised).await?;
    let id = member.id.to_string();
    let change = Change::create(
        AdminResource::Role,
        &role_path(&role, &[segment::SUPERVISED, &id]),
    );
    request
        .tx
        .roles()
        .update(role.with_supervised([member.id]))
        .await?;
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn unsupervise<O: Owner>(
    request: AdminRequest<AdministerRealm>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<RolePath>,
    Ids(link): Ids<SupervisedPath>,
) -> Result<StatusCode, AdminError> {
    let container = O::container(&request, owner).await?;
    let role = find(&request, container, path.role).await?;
    if !role.supervises.contains(&link.supervised) {
        return Err(AdminError::not_found());
    }
    let id = link.supervised.to_string();
    let change = Change::delete(
        AdminResource::Role,
        &role_path(&role, &[segment::SUPERVISED, &id]),
    );
    let supervises = role
        .supervises
        .iter()
        .copied()
        .filter(|kept| *kept != link.supervised)
        .collect();
    request
        .tx
        .roles()
        .update(Role { supervises, ..role })
        .await?;
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
