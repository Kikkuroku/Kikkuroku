mod evaluation;
mod permissions;
mod policies;

use kc_model::authz::{AdminPermission, Policy, PolicyOwner};
use kc_model::{AdminPermissionId, PolicyId};
use schemars::JsonSchema;
use serde::Deserialize;

use super::realm_route;
use crate::api::{Api, Doc, get};
use crate::error::AdminError;
use crate::representation::{AdminPermissionRepresentation, PolicyRepresentation};
use crate::request::AdminRequest;
use crate::vocabulary::{capture, segment, tag};

use self::permissions::{
    create_permission, list_permissions, read_permission, remove_permission, update_permission,
};
pub(super) use self::policies::compiles;
use self::policies::{create_policy, list_policies, read_policy, remove_policy, update_policy};

#[derive(Debug, Deserialize, JsonSchema)]
pub(super) struct PolicyPath {
    policy: PolicyId,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub(super) struct PermissionPath {
    permission: AdminPermissionId,
}

pub(super) fn routes() -> Api {
    Api::new(tag::PERMISSIONS)
        .merge(evaluation::routes())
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

pub(super) fn policy_path(id: PolicyId) -> [String; 2] {
    [segment::POLICIES.to_owned(), id.to_string()]
}

pub(super) fn permission_path(id: AdminPermissionId) -> [String; 2] {
    [segment::PERMISSIONS.to_owned(), id.to_string()]
}

pub(super) async fn find_policy<P>(
    request: &AdminRequest<P>,
    id: PolicyId,
) -> Result<Policy, AdminError> {
    request
        .tx
        .policies()
        .get(request.context(), PolicyOwner::Realm, id)
        .await?
        .ok_or_else(AdminError::not_found)
}

pub(super) async fn find_permission<P>(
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
