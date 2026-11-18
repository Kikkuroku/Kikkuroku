use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use kc_authz::AdminPermissions;
use kc_core::{AuthorizationFacts, Reference, StoredFacts, effective_roles};
use kc_model::{FieldPath, PolicyId, PolicyName, RoleContainer};

use super::realm_route;
use crate::api::{Api, Doc, post};
use crate::auth::AdminRole;
use crate::auth::bearer::management_client_id;
use crate::error::AdminError;
use crate::extract::Body;
use crate::representation::{
    AdminEvaluationRepresentation, AdminEvaluationRequest, EvaluatedAccess, access_request,
};
use crate::request::{AdminRequest, EvaluateAdminPermissions};
use crate::vocabulary::{field, segment, tag};

pub(super) fn routes() -> Api {
    Api::new(tag::PERMISSIONS).route(
        &realm_route(&[segment::PERMISSIONS, segment::EVALUATIONS]),
        post(
            evaluate,
            Doc::new(
                "What the realm's fine-grained admin permissions decide for an administrator's \
                 access to one entity, and which permissions and policies decided it",
            )
            .body::<AdminEvaluationRequest>()
            .ok::<AdminEvaluationRepresentation>(),
        ),
    )
}

/// Decides as for a token of the administrator issued to the request's client, if one. Writes
/// nothing.
async fn evaluate(
    request: AdminRequest<EvaluateAdminPermissions>,
    Body(body): Body<AdminEvaluationRequest>,
) -> Result<Json<AdminEvaluationRepresentation>, AdminError> {
    let realm = request.context();
    request
        .known(
            [(FieldPath::member(field::ADMIN), Reference::User(body.admin))]
                .into_iter()
                .chain(
                    body.client.map(|client| {
                        (FieldPath::member(field::CLIENT), Reference::Client(client))
                    }),
                )
                .collect(),
        )
        .await?;
    let facts = StoredFacts(request.tx.as_ref());
    let (policies, permissions) = facts.admin_permissions(realm).await?;
    let names: BTreeMap<PolicyId, PolicyName> = policies
        .iter()
        .map(|policy| (policy.id, policy.name.clone()))
        .collect();
    let compiled = AdminPermissions::compile(&policies, permissions).map_err(|error| {
        tracing::warn!(realm = %realm.realm_id(), %error, "admin permissions do not compile");
        AdminError::internal()
    })?;
    let identity = facts
        .identity(realm, body.admin, body.client, request.now)
        .await?;
    let lineage = match body.access {
        EvaluatedAccess::User { user, .. } => facts.lineage(realm, user).await?,
        _ => Vec::new(),
    };
    let ancestors = match body.access {
        EvaluatedAccess::Group { group, .. } => facts.ancestors(realm, group).await?,
        _ => Vec::new(),
    };
    let explanation = compiled.explain(&identity, &access_request(body.access, lineage, ancestors));
    let roles = admin_roles(&request, body.admin).await?;
    let evaluation = AdminEvaluationRepresentation::of(&explanation, &names, roles);
    request.close().await?;
    Ok(Json(evaluation))
}

/// The names of the `realm-management` roles `admin` effectively holds.
async fn admin_roles(
    request: &AdminRequest<EvaluateAdminPermissions>,
    admin: kc_model::UserId,
) -> Result<Vec<String>, AdminError> {
    let realm = request.context();
    let Some(management) = request
        .tx
        .clients()
        .get_by_client_id(realm, &management_client_id())
        .await?
    else {
        return Ok(Vec::new());
    };
    let held = effective_roles(request.tx.as_ref(), realm, admin).await?;
    let names: BTreeSet<AdminRole> = request
        .tx
        .roles()
        .get_many(realm, &held)
        .await?
        .into_iter()
        .filter(|role| role.container == RoleContainer::Client(management.id))
        .filter_map(|role| AdminRole::parse(role.name.as_str()))
        .collect();
    Ok(names
        .into_iter()
        .map(|role| role.name().to_owned())
        .collect())
}
