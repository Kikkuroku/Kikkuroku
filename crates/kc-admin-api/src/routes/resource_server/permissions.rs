use axum::Json;
use axum::http::StatusCode;
use kc_model::resource_server::{ResourcePermission, ServerContext};
use kc_model::{AdminResource, ClientId, ResourcePermissionId};
use schemars::JsonSchema;
use serde::Deserialize;

use super::{ServerPath, authorization_path, authorization_route, server};
use crate::api::{Api, Doc, get};
use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::ResourcePermissionRepresentation;
use crate::request::{AdminRequest, Change, ManageClient, ViewClient};
use crate::version::{Precondition, Versioned};
use crate::vocabulary::{capture, segment, tag};

#[derive(Debug, Deserialize, JsonSchema)]
struct PermissionPath {
    client: ClientId,
    permission: ResourcePermissionId,
}

pub(super) fn routes() -> Api {
    Api::new(tag::AUTHORIZATION)
        .route(
            &authorization_route(&[segment::PERMISSIONS]),
            get(
                list,
                Doc::new("List the resource server's permissions, by name")
                    .ok::<Vec<ResourcePermissionRepresentation>>(),
            )
            .post(
                create,
                Doc::new("Create a permission of the resource server")
                    .body::<ResourcePermissionRepresentation>()
                    .created::<ResourcePermissionRepresentation>(),
            ),
        )
        .route(
            &authorization_route(&[segment::PERMISSIONS, capture::PERMISSION]),
            get(
                read,
                Doc::new("Read a permission of the resource server")
                    .ok::<ResourcePermissionRepresentation>()
                    .versioned(),
            )
            .put(
                update,
                Doc::new("Update a permission of the resource server")
                    .body::<ResourcePermissionRepresentation>()
                    .ok::<ResourcePermissionRepresentation>()
                    .versioned(),
            )
            .delete(
                remove,
                Doc::new("Delete a permission of the resource server").no_content(),
            ),
        )
}

fn permission_path(client: ClientId, id: ResourcePermissionId) -> Vec<String> {
    authorization_path(client, &[segment::PERMISSIONS.to_owned(), id.to_string()])
}

async fn find_permission<P>(
    request: &AdminRequest<P>,
    at: ServerContext,
    id: ResourcePermissionId,
) -> Result<ResourcePermission, AdminError> {
    request
        .tx
        .resource_permissions()
        .get(at, id)
        .await?
        .ok_or_else(AdminError::not_found)
}

async fn list(
    request: AdminRequest<ViewClient>,
    Ids(path): Ids<ServerPath>,
) -> Result<Json<Vec<ResourcePermissionRepresentation>>, AdminError> {
    let (_, _, at) = server(&request, path.client).await?;
    let permissions = request.tx.resource_permissions().list(at).await?;
    request.close().await?;
    Ok(Json(
        permissions
            .iter()
            .map(ResourcePermissionRepresentation::from)
            .collect(),
    ))
}

/// The policies a permission names must be the server's.
async fn create(
    request: AdminRequest<ManageClient>,
    Ids(path): Ids<ServerPath>,
    Body(body): Body<ResourcePermissionRepresentation>,
) -> Result<(StatusCode, Json<ResourcePermissionRepresentation>), AdminError> {
    let (_, _, at) = server(&request, path.client).await?;
    request.known(body.references(at.owner())).await?;
    let base = ResourcePermission::new(
        ResourcePermissionId::generate(),
        at,
        body.name.clone(),
        body.protects.clone(),
        body.policies.iter().copied(),
    );
    let permission = body.apply(&base)?;
    let created = request.tx.resource_permissions().create(permission).await?;
    let representation = ResourcePermissionRepresentation::from(&created);
    let change = Change::create(
        AdminResource::AuthorizationPermission,
        &permission_path(path.client, created.id),
    )
    .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

async fn read(
    request: AdminRequest<ViewClient>,
    Ids(path): Ids<PermissionPath>,
) -> Result<Versioned<ResourcePermissionRepresentation>, AdminError> {
    let (_, _, at) = server(&request, path.client).await?;
    let permission = find_permission(&request, at, path.permission).await?;
    request.close().await?;
    Versioned::new(ResourcePermissionRepresentation::from(&permission))
}

async fn update(
    request: AdminRequest<ManageClient>,
    Ids(path): Ids<PermissionPath>,
    precondition: Precondition,
    Body(body): Body<ResourcePermissionRepresentation>,
) -> Result<Versioned<ResourcePermissionRepresentation>, AdminError> {
    let (_, _, at) = server(&request, path.client).await?;
    let existing = find_permission(&request, at, path.permission).await?;
    precondition.check(&ResourcePermissionRepresentation::from(&existing))?;
    request.known(body.references(at.owner())).await?;
    let permission = body.apply(&existing)?;
    let updated = request.tx.resource_permissions().update(permission).await?;
    let representation = ResourcePermissionRepresentation::from(&updated);
    let change = Change::update(
        AdminResource::AuthorizationPermission,
        &permission_path(path.client, updated.id),
    )
    .with_representation(&representation);
    request.commit([change]).await?;
    Versioned::new(representation)
}

async fn remove(
    request: AdminRequest<ManageClient>,
    Ids(path): Ids<PermissionPath>,
) -> Result<StatusCode, AdminError> {
    let (_, _, at) = server(&request, path.client).await?;
    if !request
        .tx
        .resource_permissions()
        .delete(at, path.permission)
        .await?
    {
        return Err(AdminError::not_found());
    }
    let change = Change::delete(
        AdminResource::AuthorizationPermission,
        &permission_path(path.client, path.permission),
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
