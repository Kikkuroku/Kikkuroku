use axum::Json;
use axum::http::StatusCode;
use kc_model::authz::Policy;
use kc_model::resource_server::ServerContext;
use kc_model::{AdminResource, ClientId, PolicyId};
use kc_storage::ErrorKind;
use schemars::JsonSchema;
use serde::Deserialize;

use super::{ServerPath, authorization_path, authorization_route, server};
use crate::api::{Api, Doc, get};
use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::PolicyRepresentation;
use crate::request::{AdminRequest, Change, ManageClient, ViewClient};
use crate::routes::authz::compiles;
use crate::version::{Precondition, Versioned};
use crate::violation::Refusal;
use crate::vocabulary::{capture, segment, tag};

#[derive(Debug, Deserialize, JsonSchema)]
struct PolicyPath {
    client: ClientId,
    policy: PolicyId,
}

pub(super) fn routes() -> Api {
    Api::new(tag::AUTHORIZATION)
        .route(
            &authorization_route(&[segment::POLICIES]),
            get(
                list,
                Doc::new("List the resource server's policies, by name")
                    .ok::<Vec<PolicyRepresentation>>(),
            )
            .post(
                create,
                Doc::new("Create a policy of the resource server")
                    .body::<PolicyRepresentation>()
                    .created::<PolicyRepresentation>(),
            ),
        )
        .route(
            &authorization_route(&[segment::POLICIES, capture::POLICY]),
            get(
                read,
                Doc::new("Read a policy of the resource server")
                    .ok::<PolicyRepresentation>()
                    .versioned(),
            )
            .put(
                update,
                Doc::new("Update a policy of the resource server")
                    .body::<PolicyRepresentation>()
                    .ok::<PolicyRepresentation>()
                    .versioned(),
            )
            .delete(
                remove,
                Doc::new("Delete a policy no aggregate or permission names").no_content(),
            ),
        )
}

fn policy_path(client: ClientId, id: PolicyId) -> Vec<String> {
    authorization_path(client, &[segment::POLICIES.to_owned(), id.to_string()])
}

async fn find_policy<P>(
    request: &AdminRequest<P>,
    at: ServerContext,
    id: PolicyId,
) -> Result<Policy, AdminError> {
    request
        .tx
        .policies()
        .get(at.realm(), at.owner(), id)
        .await?
        .ok_or_else(AdminError::not_found)
}

async fn list(
    request: AdminRequest<ViewClient>,
    Ids(path): Ids<ServerPath>,
) -> Result<Json<Vec<PolicyRepresentation>>, AdminError> {
    let (_, _, at) = server(&request, path.client).await?;
    let policies = request.tx.policies().list(at.realm(), at.owner()).await?;
    request.close().await?;
    Ok(Json(
        policies.iter().map(PolicyRepresentation::from).collect(),
    ))
}

/// The policies an aggregate combines must be the server's and must not lead back to it.
async fn create(
    request: AdminRequest<ManageClient>,
    Ids(path): Ids<ServerPath>,
    Body(body): Body<PolicyRepresentation>,
) -> Result<(StatusCode, Json<PolicyRepresentation>), AdminError> {
    let (_, _, at) = server(&request, path.client).await?;
    request.known(body.references(at.owner())).await?;
    let base = Policy::new(
        PolicyId::generate(),
        at.realm(),
        body.name.clone(),
        body.rule.clone(),
    )
    .with_owner(at.owner());
    let policy = body.apply(&base)?;
    compiles(&request, at.owner(), &policy).await?;
    let created = request.tx.policies().create(policy).await?;
    let representation = PolicyRepresentation::from(&created);
    let change = Change::create(
        AdminResource::AuthorizationPolicy,
        &policy_path(path.client, created.id),
    )
    .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

async fn read(
    request: AdminRequest<ViewClient>,
    Ids(path): Ids<PolicyPath>,
) -> Result<Versioned<PolicyRepresentation>, AdminError> {
    let (_, _, at) = server(&request, path.client).await?;
    let policy = find_policy(&request, at, path.policy).await?;
    request.close().await?;
    Versioned::new(PolicyRepresentation::from(&policy))
}

async fn update(
    request: AdminRequest<ManageClient>,
    Ids(path): Ids<PolicyPath>,
    precondition: Precondition,
    Body(body): Body<PolicyRepresentation>,
) -> Result<Versioned<PolicyRepresentation>, AdminError> {
    let (_, _, at) = server(&request, path.client).await?;
    let existing = find_policy(&request, at, path.policy).await?;
    precondition.check(&PolicyRepresentation::from(&existing))?;
    request.known(body.references(at.owner())).await?;
    let policy = body.apply(&existing)?;
    compiles(&request, at.owner(), &policy).await?;
    let updated = request.tx.policies().update(policy).await?;
    let representation = PolicyRepresentation::from(&updated);
    let change = Change::update(
        AdminResource::AuthorizationPolicy,
        &policy_path(path.client, updated.id),
    )
    .with_representation(&representation);
    request.commit([change]).await?;
    Versioned::new(representation)
}

async fn remove(
    request: AdminRequest<ManageClient>,
    Ids(path): Ids<PolicyPath>,
) -> Result<StatusCode, AdminError> {
    let (_, _, at) = server(&request, path.client).await?;
    let deleted = match request
        .tx
        .policies()
        .delete(at.realm(), at.owner(), path.policy)
        .await
    {
        Err(error) if error.kind() == ErrorKind::Constraint => {
            return Err(AdminError::conflict(&Refusal::PolicyInUse));
        }
        deleted => deleted?,
    };
    if !deleted {
        return Err(AdminError::not_found());
    }
    let change = Change::delete(
        AdminResource::AuthorizationPolicy,
        &policy_path(path.client, path.policy),
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
