use axum::Json;
use axum::http::StatusCode;
use kc_model::resource_server::{Resource, ServerContext};
use kc_model::{AdminResource, ClientId, ResourceId};
use schemars::JsonSchema;
use serde::Deserialize;

use super::{ServerPath, authorization_path, authorization_route, server};
use crate::api::{Api, Doc, get};
use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::ResourceRepresentation;
use crate::request::{AdminRequest, Change, ManageClient, ViewClient};
use crate::version::{Precondition, Versioned};
use crate::vocabulary::{capture, segment, tag};

#[derive(Debug, Deserialize, JsonSchema)]
struct ResourcePath {
    client: ClientId,
    resource: ResourceId,
}

pub(super) fn routes() -> Api {
    Api::new(tag::AUTHORIZATION)
        .route(
            &authorization_route(&[segment::RESOURCES]),
            get(
                list,
                Doc::new("List the resource server's resources, by name")
                    .ok::<Vec<ResourceRepresentation>>(),
            )
            .post(
                create,
                Doc::new("Create a resource of the resource server")
                    .body::<ResourceRepresentation>()
                    .created::<ResourceRepresentation>(),
            ),
        )
        .route(
            &authorization_route(&[segment::RESOURCES, capture::RESOURCE]),
            get(
                read,
                Doc::new("Read a resource of the resource server")
                    .ok::<ResourceRepresentation>()
                    .versioned(),
            )
            .put(
                update,
                Doc::new("Update a resource of the resource server")
                    .body::<ResourceRepresentation>()
                    .ok::<ResourceRepresentation>()
                    .versioned(),
            )
            .delete(
                remove,
                Doc::new("Delete a resource; permissions naming it no longer apply to it")
                    .no_content(),
            ),
        )
}

fn resource_path(client: ClientId, id: ResourceId) -> Vec<String> {
    authorization_path(client, &[segment::RESOURCES.to_owned(), id.to_string()])
}

async fn find_resource<P>(
    request: &AdminRequest<P>,
    at: ServerContext,
    id: ResourceId,
) -> Result<Resource, AdminError> {
    request
        .tx
        .resources()
        .get(at, id)
        .await?
        .ok_or_else(AdminError::not_found)
}

async fn list(
    request: AdminRequest<ViewClient>,
    Ids(path): Ids<ServerPath>,
) -> Result<Json<Vec<ResourceRepresentation>>, AdminError> {
    let (_, _, at) = server(&request, path.client).await?;
    let resources = request.tx.resources().list(at).await?;
    request.close().await?;
    Ok(Json(
        resources.iter().map(ResourceRepresentation::from).collect(),
    ))
}

async fn create(
    request: AdminRequest<ManageClient>,
    Ids(path): Ids<ServerPath>,
    Body(body): Body<ResourceRepresentation>,
) -> Result<(StatusCode, Json<ResourceRepresentation>), AdminError> {
    let (_, _, at) = server(&request, path.client).await?;
    let base = Resource::new(ResourceId::generate(), at, body.name.clone());
    let created = request.tx.resources().create(body.apply(&base)).await?;
    let representation = ResourceRepresentation::from(&created);
    let change = Change::create(
        AdminResource::AuthorizationResource,
        &resource_path(path.client, created.id),
    )
    .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

async fn read(
    request: AdminRequest<ViewClient>,
    Ids(path): Ids<ResourcePath>,
) -> Result<Versioned<ResourceRepresentation>, AdminError> {
    let (_, _, at) = server(&request, path.client).await?;
    let resource = find_resource(&request, at, path.resource).await?;
    request.close().await?;
    Versioned::new(ResourceRepresentation::from(&resource))
}

async fn update(
    request: AdminRequest<ManageClient>,
    Ids(path): Ids<ResourcePath>,
    precondition: Precondition,
    Body(body): Body<ResourceRepresentation>,
) -> Result<Versioned<ResourceRepresentation>, AdminError> {
    let (_, _, at) = server(&request, path.client).await?;
    let existing = find_resource(&request, at, path.resource).await?;
    precondition.check(&ResourceRepresentation::from(&existing))?;
    let updated = request.tx.resources().update(body.apply(&existing)).await?;
    let representation = ResourceRepresentation::from(&updated);
    let change = Change::update(
        AdminResource::AuthorizationResource,
        &resource_path(path.client, updated.id),
    )
    .with_representation(&representation);
    request.commit([change]).await?;
    Versioned::new(representation)
}

async fn remove(
    request: AdminRequest<ManageClient>,
    Ids(path): Ids<ResourcePath>,
) -> Result<StatusCode, AdminError> {
    let (_, _, at) = server(&request, path.client).await?;
    if !request.tx.resources().delete(at, path.resource).await? {
        return Err(AdminError::not_found());
    }
    let change = Change::delete(
        AdminResource::AuthorizationResource,
        &resource_path(path.client, path.resource),
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
