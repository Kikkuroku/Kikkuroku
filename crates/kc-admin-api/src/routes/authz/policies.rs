use axum::Json;
use axum::http::StatusCode;
use kc_authz::{CompileErrorKind, Policies};
use kc_model::authz::{Policy, PolicyOwner};
use kc_model::{AdminResource, EntityKind, Invalid, PolicyId, Refused};
use kc_storage::ErrorKind;

use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::{PolicyRepresentation, aggregate_members};
use crate::request::{AdminRequest, Change, ManageRealm, ViewRealm};
use crate::version::{Precondition, Versioned};
use crate::violation::Refusal;

use super::{PolicyPath, find_policy, policy_path};

/// Fails unless the policies of `owner`, with `candidate` in place, compile: an aggregate must
/// not contain itself.
pub(in crate::routes) async fn compiles<P>(
    request: &AdminRequest<P>,
    owner: PolicyOwner,
    candidate: &Policy,
) -> Result<(), AdminError> {
    let policies: Vec<Policy> = request
        .tx
        .policies()
        .list(request.context(), owner)
        .await?
        .into_iter()
        .filter(|policy| policy.id != candidate.id)
        .chain([candidate.clone()])
        .collect();
    Policies::compile(&policies).map(|_| ()).map_err(|error| {
        let refused = match error.kind() {
            CompileErrorKind::Cycle => Refused::new(aggregate_members(), Refusal::PolicyCycle),
            CompileErrorKind::Unknown => Refused::new(
                aggregate_members(),
                Invalid::Unknown {
                    kind: EntityKind::Policy,
                },
            ),
        };
        AdminError::validation(vec![refused])
    })
}

pub(super) async fn list_policies(
    request: AdminRequest<ViewRealm>,
) -> Result<Json<Vec<PolicyRepresentation>>, AdminError> {
    let policies = request
        .tx
        .policies()
        .list(request.context(), PolicyOwner::Realm)
        .await?;
    request.close().await?;
    Ok(Json(
        policies.iter().map(PolicyRepresentation::from).collect(),
    ))
}

/// The policies an aggregate combines must exist and must not lead back to it.
pub(super) async fn create_policy(
    request: AdminRequest<ManageRealm>,
    Body(body): Body<PolicyRepresentation>,
) -> Result<(StatusCode, Json<PolicyRepresentation>), AdminError> {
    request.known(body.references(PolicyOwner::Realm)).await?;
    let base = Policy::new(
        PolicyId::generate(),
        request.context(),
        body.name.clone(),
        body.rule.clone(),
    );
    let policy = body.apply(&base)?;
    compiles(&request, PolicyOwner::Realm, &policy).await?;
    let created = request.tx.policies().create(policy).await?;
    let representation = PolicyRepresentation::from(&created);
    let change = Change::create(AdminResource::AuthorizationPolicy, &policy_path(created.id))
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

pub(super) async fn read_policy(
    request: AdminRequest<ViewRealm>,
    Ids(path): Ids<PolicyPath>,
) -> Result<Versioned<PolicyRepresentation>, AdminError> {
    let policy = find_policy(&request, path.policy).await?;
    request.close().await?;
    Versioned::new(PolicyRepresentation::from(&policy))
}

pub(super) async fn update_policy(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<PolicyPath>,
    precondition: Precondition,
    Body(body): Body<PolicyRepresentation>,
) -> Result<Versioned<PolicyRepresentation>, AdminError> {
    let existing = find_policy(&request, path.policy).await?;
    precondition.check(&PolicyRepresentation::from(&existing))?;
    request.known(body.references(PolicyOwner::Realm)).await?;
    let policy = body.apply(&existing)?;
    compiles(&request, PolicyOwner::Realm, &policy).await?;
    let updated = request.tx.policies().update(policy).await?;
    let representation = PolicyRepresentation::from(&updated);
    let change = Change::update(AdminResource::AuthorizationPolicy, &policy_path(updated.id))
        .with_representation(&representation);
    request.commit([change]).await?;
    Versioned::new(representation)
}

pub(super) async fn remove_policy(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<PolicyPath>,
) -> Result<StatusCode, AdminError> {
    let deleted = match request
        .tx
        .policies()
        .delete(request.context(), PolicyOwner::Realm, path.policy)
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
        &policy_path(path.policy),
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
