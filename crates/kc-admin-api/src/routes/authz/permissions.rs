use axum::Json;
use axum::http::StatusCode;
use kc_model::authz::AdminPermission;
use kc_model::{AdminPermissionId, AdminResource};

use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::AdminPermissionRepresentation;
use crate::request::{AdminRequest, AdministerRealm, Change, ViewRealm};
use crate::version::{Precondition, Versioned};

use super::{PermissionPath, find_permission, permission_path};

pub(super) async fn list_permissions(
    request: AdminRequest<ViewRealm>,
) -> Result<Json<Vec<AdminPermissionRepresentation>>, AdminError> {
    let permissions = request
        .tx
        .admin_permissions()
        .list(request.context())
        .await?;
    request.close().await?;
    Ok(Json(
        permissions
            .iter()
            .map(AdminPermissionRepresentation::from)
            .collect(),
    ))
}

/// The policies and the entities a permission names must exist.
pub(super) async fn create_permission(
    request: AdminRequest<AdministerRealm>,
    Body(body): Body<AdminPermissionRepresentation>,
) -> Result<(StatusCode, Json<AdminPermissionRepresentation>), AdminError> {
    request.known(body.references()).await?;
    let base = AdminPermission::new(
        AdminPermissionId::generate(),
        request.context(),
        body.name.clone(),
        body.grant.clone(),
        body.policies.iter().copied(),
    );
    let permission = body.apply(&base)?;
    let created = request.tx.admin_permissions().create(permission).await?;
    let representation = AdminPermissionRepresentation::from(&created);
    let change = Change::create(AdminResource::AdminPermission, &permission_path(created.id))
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

pub(super) async fn read_permission(
    request: AdminRequest<ViewRealm>,
    Ids(path): Ids<PermissionPath>,
) -> Result<Versioned<AdminPermissionRepresentation>, AdminError> {
    let permission = find_permission(&request, path.permission).await?;
    request.close().await?;
    Versioned::new(AdminPermissionRepresentation::from(&permission))
}

pub(super) async fn update_permission(
    request: AdminRequest<AdministerRealm>,
    Ids(path): Ids<PermissionPath>,
    precondition: Precondition,
    Body(body): Body<AdminPermissionRepresentation>,
) -> Result<Versioned<AdminPermissionRepresentation>, AdminError> {
    let existing = find_permission(&request, path.permission).await?;
    precondition.check(&AdminPermissionRepresentation::from(&existing))?;
    request.known(body.references()).await?;
    let permission = body.apply(&existing)?;
    let updated = request.tx.admin_permissions().update(permission).await?;
    let representation = AdminPermissionRepresentation::from(&updated);
    let change = Change::update(AdminResource::AdminPermission, &permission_path(updated.id))
        .with_representation(&representation);
    request.commit([change]).await?;
    Versioned::new(representation)
}

pub(super) async fn remove_permission(
    request: AdminRequest<AdministerRealm>,
    Ids(path): Ids<PermissionPath>,
) -> Result<StatusCode, AdminError> {
    if !request
        .tx
        .admin_permissions()
        .delete(request.context(), path.permission)
        .await?
    {
        return Err(AdminError::not_found());
    }
    let change = Change::delete(
        AdminResource::AdminPermission,
        &permission_path(path.permission),
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
