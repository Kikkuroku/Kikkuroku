use axum::Json;
use axum::http::StatusCode;
use kc_model::{AdminResource, ClientScope, ClientScopeId};
use schemars::JsonSchema;
use serde::Deserialize;

use super::realm_route;
use crate::api::{Api, Doc, get};
use crate::error::AdminError;
use crate::extract::{Body, Ids, Params};
use crate::paging::{PageParams, Paged};
use crate::representation::ClientScopeRepresentation;
use crate::request::{AdminRequest, Change, ManageRealm, ViewRealm};
use crate::version::{Precondition, Versioned};
use crate::vocabulary::{capture, segment, tag};

#[derive(Debug, Deserialize, JsonSchema)]
pub(super) struct ScopePath {
    pub(super) scope: ClientScopeId,
}

pub(super) fn routes() -> Api {
    Api::new(tag::CLIENT_SCOPES)
        .route(
            &realm_route(&[segment::CLIENT_SCOPES]),
            get(
                list,
                Doc::new("List client scopes")
                    .query::<PageParams>()
                    .ok::<Paged<ClientScopeRepresentation>>(),
            )
            .post(
                create,
                Doc::new("Create a client scope")
                    .body::<ClientScopeRepresentation>()
                    .created::<ClientScopeRepresentation>(),
            ),
        )
        .route(
            &realm_route(&[segment::CLIENT_SCOPES, capture::SCOPE]),
            get(
                read,
                Doc::new("Read a client scope")
                    .ok::<ClientScopeRepresentation>()
                    .versioned(),
            )
            .put(
                update,
                Doc::new("Update a client scope")
                    .body::<ClientScopeRepresentation>()
                    .ok::<ClientScopeRepresentation>()
                    .versioned(),
            )
            .delete(
                remove,
                Doc::new(
                    "Delete a client scope, detaching it from clients, realm defaults and consents",
                )
                .no_content(),
            ),
        )
}

async fn find<P>(request: &AdminRequest<P>, id: ClientScopeId) -> Result<ClientScope, AdminError> {
    request
        .tx
        .client_scopes()
        .get(request.context(), id)
        .await?
        .ok_or_else(AdminError::not_found)
}

async fn list(
    request: AdminRequest<ViewRealm>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<ClientScopeRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let scopes = request.tx.client_scopes().list(request.context()).await?;
    request.close().await?;
    Ok(Json(paging.of(scopes, |scope| {
        ClientScopeRepresentation::from(&scope)
    })))
}

async fn create(
    request: AdminRequest<ManageRealm>,
    Body(body): Body<ClientScopeRepresentation>,
) -> Result<(StatusCode, Json<ClientScopeRepresentation>), AdminError> {
    let base = ClientScope::new(
        ClientScopeId::generate(),
        request.context(),
        body.name.clone(),
    );
    let scope = request.tx.client_scopes().create(body.apply(base)).await?;
    let representation = ClientScopeRepresentation::from(&scope);
    let id = scope.id.to_string();
    let change = Change::create(AdminResource::ClientScope, &[segment::CLIENT_SCOPES, &id])
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

async fn read(
    request: AdminRequest<ViewRealm>,
    Ids(path): Ids<ScopePath>,
) -> Result<Versioned<ClientScopeRepresentation>, AdminError> {
    let scope = find(&request, path.scope).await?;
    request.close().await?;
    Versioned::new(ClientScopeRepresentation::from(&scope))
}

async fn update(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<ScopePath>,
    precondition: Precondition,
    Body(body): Body<ClientScopeRepresentation>,
) -> Result<Versioned<ClientScopeRepresentation>, AdminError> {
    request.may_change_scope(path.scope)?;
    let existing = find(&request, path.scope).await?;
    precondition.check(&ClientScopeRepresentation::from(&existing))?;
    let scope = request
        .tx
        .client_scopes()
        .update(body.apply(existing))
        .await?;
    let representation = ClientScopeRepresentation::from(&scope);
    let id = scope.id.to_string();
    let change = Change::update(AdminResource::ClientScope, &[segment::CLIENT_SCOPES, &id])
        .with_representation(&representation);
    request.commit([change]).await?;
    Versioned::new(representation)
}

/// Also detaches the scope from clients, realm defaults and consents.
async fn remove(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<ScopePath>,
) -> Result<StatusCode, AdminError> {
    request.may_change_scope(path.scope)?;
    if !request
        .tx
        .client_scopes()
        .delete(request.context(), path.scope)
        .await?
    {
        return Err(AdminError::not_found());
    }
    let id = path.scope.to_string();
    let change = Change::delete(AdminResource::ClientScope, &[segment::CLIENT_SCOPES, &id]);
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
