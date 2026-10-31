use axum::Json;
use axum::http::StatusCode;
use kc_authz::{CompileErrorKind, Policies};
use kc_model::authz::{AdminPermission, Policy, PolicyOwner};
use kc_model::{AdminPermissionId, AdminResource, EntityKind, Invalid, PolicyId, Refused};
use kc_storage::ErrorKind;
use schemars::JsonSchema;
use serde::Deserialize;

use super::realm_route;
use crate::api::{Api, Doc, get};
use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::{
    AdminPermissionRepresentation, PolicyRepresentation, aggregate_members,
};
use crate::request::{AdminRequest, Change, ManageRealm, ViewRealm};
use crate::version::{Precondition, Versioned};
use crate::violation::Refusal;
use crate::vocabulary::{capture, segment, tag};

#[derive(Debug, Deserialize, JsonSchema)]
struct PolicyPath {
    policy: PolicyId,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct PermissionPath {
    permission: AdminPermissionId,
}

pub(super) fn routes() -> Api {
    Api::new(tag::PERMISSIONS)
        .route(
            &realm_route(&[segment::POLICIES]),
            get(
                list_policies,
                Doc::new("List the realm's authorization policies, by name")
                    .ok::<Vec<PolicyRepresentation>>(),
            )
            .post(
                create_policy,
                Doc::new("Create an authorization policy")
                    .body::<PolicyRepresentation>()
                    .created::<PolicyRepresentation>(),
            ),
        )
        .route(
            &realm_route(&[segment::POLICIES, capture::POLICY]),
            get(
                read_policy,
                Doc::new("Read an authorization policy")
                    .ok::<PolicyRepresentation>()
                    .versioned(),
            )
            .put(
                update_policy,
                Doc::new("Update an authorization policy")
                    .body::<PolicyRepresentation>()
                    .ok::<PolicyRepresentation>()
                    .versioned(),
            )
            .delete(
                remove_policy,
                Doc::new("Delete a policy no aggregate or permission names").no_content(),
            ),
        )
        .route(
            &realm_route(&[segment::PERMISSIONS]),
            get(
                list_permissions,
                Doc::new("List the realm's fine-grained admin permissions, by name")
                    .ok::<Vec<AdminPermissionRepresentation>>(),
            )
            .post(
                create_permission,
                Doc::new("Create a fine-grained admin permission")
                    .body::<AdminPermissionRepresentation>()
                    .created::<AdminPermissionRepresentation>(),
            ),
        )
        .route(
            &realm_route(&[segment::PERMISSIONS, capture::PERMISSION]),
            get(
                read_permission,
                Doc::new("Read a fine-grained admin permission")
                    .ok::<AdminPermissionRepresentation>()
                    .versioned(),
            )
            .put(
                update_permission,
                Doc::new("Update a fine-grained admin permission")
                    .body::<AdminPermissionRepresentation>()
                    .ok::<AdminPermissionRepresentation>()
                    .versioned(),
            )
            .delete(
                remove_permission,
                Doc::new("Delete a fine-grained admin permission").no_content(),
            ),
        )
}

fn policy_path(id: PolicyId) -> [String; 2] {
    [segment::POLICIES.to_owned(), id.to_string()]
}

fn permission_path(id: AdminPermissionId) -> [String; 2] {
    [segment::PERMISSIONS.to_owned(), id.to_string()]
}

async fn find_policy<P>(request: &AdminRequest<P>, id: PolicyId) -> Result<Policy, AdminError> {
    request
        .tx
        .policies()
        .get(request.context(), PolicyOwner::Realm, id)
        .await?
        .ok_or_else(AdminError::not_found)
}

async fn find_permission<P>(
    request: &AdminRequest<P>,
    id: AdminPermissionId,
) -> Result<AdminPermission, AdminError> {
    request
        .tx
        .admin_permissions()
        .get(request.context(), id)
        .await?
        .ok_or_else(AdminError::not_found)
}

/// Fails unless the policies of `owner`, with `candidate` in place, compile: an aggregate must
/// not contain itself.
pub(super) async fn compiles<P>(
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

async fn list_policies(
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
async fn create_policy(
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

async fn read_policy(
    request: AdminRequest<ViewRealm>,
    Ids(path): Ids<PolicyPath>,
) -> Result<Versioned<PolicyRepresentation>, AdminError> {
    let policy = find_policy(&request, path.policy).await?;
    request.close().await?;
    Versioned::new(PolicyRepresentation::from(&policy))
}

async fn update_policy(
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

async fn remove_policy(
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

async fn list_permissions(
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
async fn create_permission(
    request: AdminRequest<ManageRealm>,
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

async fn read_permission(
    request: AdminRequest<ViewRealm>,
    Ids(path): Ids<PermissionPath>,
) -> Result<Versioned<AdminPermissionRepresentation>, AdminError> {
    let permission = find_permission(&request, path.permission).await?;
    request.close().await?;
    Versioned::new(AdminPermissionRepresentation::from(&permission))
}

async fn update_permission(
    request: AdminRequest<ManageRealm>,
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

async fn remove_permission(
    request: AdminRequest<ManageRealm>,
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
