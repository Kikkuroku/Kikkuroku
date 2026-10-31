use axum::Json;
use axum::http::StatusCode;
use kc_model::resource_server::{ResourceScope, ServerContext};
use kc_model::{AdminResource, ClientId, ResourceScopeId};
use schemars::JsonSchema;
use serde::Deserialize;

use super::{ServerPath, authorization_path, authorization_route, server};
use crate::api::{Api, Doc, get};
use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::ResourceScopeRepresentation;
use crate::request::{AdminRequest, Change, ManageClient, ViewClient};
use crate::version::{Precondition, Versioned};
use crate::vocabulary::{capture, segment, tag};

#[derive(Debug, Deserialize, JsonSchema)]
struct ScopePath {
    client: ClientId,
    scope: ResourceScopeId,
}

pub(super) fn routes() -> Api {
    Api::new(tag::AUTHORIZATION)
        .route(
            &authorization_route(&[segment::SCOPES]),
            get(
                list,
                Doc::new("List the resource server's scopes, by name")
                    .ok::<Vec<ResourceScopeRepresentation>>(),
            )
            .post(
                create,
                Doc::new("Create a scope of the resource server")
                    .body::<ResourceScopeRepresentation>()
                    .created::<ResourceScopeRepresentation>(),
            ),
        )
        .route(
            &authorization_route(&[segment::SCOPES, capture::SCOPE]),
            get(
                read,
                Doc::new("Read a scope of the resource server")
                    .ok::<ResourceScopeRepresentation>()
                    .versioned(),
            )
            .put(
                update,
                Doc::new("Update a scope of the resource server")
                    .body::<ResourceScopeRepresentation>()
                    .ok::<ResourceScopeRepresentation>()
                    .versioned(),
            )
            .delete(
                remove,
                Doc::new("Delete a scope; the resources having it lose it").no_content(),
            ),
        )
}

fn scope_path(client: ClientId, id: ResourceScopeId) -> Vec<String> {
    authorization_path(client, &[segment::SCOPES.to_owned(), id.to_string()])
}

async fn find_scope<P>(
    request: &AdminRequest<P>,
    at: ServerContext,
    id: ResourceScopeId,
) -> Result<ResourceScope, AdminError> {
    request
        .tx
        .resource_scopes()
        .get(at, id)
        .await?
        .ok_or_else(AdminError::not_found)
}

async fn list(
    request: AdminRequest<ViewClient>,
    Ids(path): Ids<ServerPath>,
) -> Result<Json<Vec<ResourceScopeRepresentation>>, AdminError> {
    let (_, _, at) = server(&request, path.client).await?;
    let scopes = request.tx.resource_scopes().list(at).await?;
    request.close().await?;
    Ok(Json(
        scopes
            .iter()
            .map(ResourceScopeRepresentation::from)
            .collect(),
    ))
}

async fn create(
    request: AdminRequest<ManageClient>,
    Ids(path): Ids<ServerPath>,
    Body(body): Body<ResourceScopeRepresentation>,
) -> Result<(StatusCode, Json<ResourceScopeRepresentation>), AdminError> {
    let (_, _, at) = server(&request, path.client).await?;
    let base = ResourceScope::new(ResourceScopeId::generate(), at, body.name.clone());
    let created = request
        .tx
        .resource_scopes()
        .create(body.apply(&base))
        .await?;
    let representation = ResourceScopeRepresentation::from(&created);
    let change = Change::create(
        AdminResource::AuthorizationScope,
        &scope_path(path.client, created.id),
    )
    .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

async fn read(
    request: AdminRequest<ViewClient>,
    Ids(path): Ids<ScopePath>,
) -> Result<Versioned<ResourceScopeRepresentation>, AdminError> {
    let (_, _, at) = server(&request, path.client).await?;
    let scope = find_scope(&request, at, path.scope).await?;
    request.close().await?;
    Versioned::new(ResourceScopeRepresentation::from(&scope))
}

async fn update(
    request: AdminRequest<ManageClient>,
    Ids(path): Ids<ScopePath>,
    precondition: Precondition,
    Body(body): Body<ResourceScopeRepresentation>,
) -> Result<Versioned<ResourceScopeRepresentation>, AdminError> {
    let (_, _, at) = server(&request, path.client).await?;
    let existing = find_scope(&request, at, path.scope).await?;
    precondition.check(&ResourceScopeRepresentation::from(&existing))?;
    let updated = request
        .tx
        .resource_scopes()
        .update(body.apply(&existing))
        .await?;
    let representation = ResourceScopeRepresentation::from(&updated);
    let change = Change::update(
        AdminResource::AuthorizationScope,
        &scope_path(path.client, updated.id),
    )
    .with_representation(&representation);
    request.commit([change]).await?;
    Versioned::new(representation)
}

async fn remove(
    request: AdminRequest<ManageClient>,
    Ids(path): Ids<ScopePath>,
) -> Result<StatusCode, AdminError> {
    let (_, _, at) = server(&request, path.client).await?;
    if !request.tx.resource_scopes().delete(at, path.scope).await? {
        return Err(AdminError::not_found());
    }
    let change = Change::delete(
        AdminResource::AuthorizationScope,
        &scope_path(path.client, path.scope),
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
