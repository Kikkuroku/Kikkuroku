//! A client's authorization as resource server, written with its client: all of it with a new
//! client, replacing what the resource server held with an overwritten one.

mod checks;
mod context;
mod written;

use std::collections::BTreeMap;

use kc_model::authz::Policy;
use kc_model::resource_server::{Resource, ResourcePermission, ResourceScope, ServerContext};
use kc_model::{
    PolicyId, PolicyName, ResourceId, ResourceName, ResourcePermissionId, ResourceScopeId,
    ResourceScopeName,
};

use super::Step;
use super::written::{Outcome, Written};

use self::checks::writes;

/// What a client's authorization writes and deletes.
pub(super) struct PlannedAuthorization {
    server: ServerContext,
    scopes: Vec<Written<ResourceScope>>,
    resources: Vec<Written<Resource>>,
    policies: Vec<Written<Policy>>,
    permissions: Vec<Written<ResourcePermission>>,
    /// What the resource server held that the document leaves out.
    left_out: LeftOut,
}

#[derive(Default)]
pub(super) struct LeftOut {
    scopes: Vec<ResourceScopeId>,
    resources: Vec<ResourceId>,
    policies: Vec<PolicyId>,
    permissions: Vec<ResourcePermissionId>,
}

impl LeftOut {
    fn is_empty(&self) -> bool {
        self.scopes.is_empty()
            && self.resources.is_empty()
            && self.policies.is_empty()
            && self.permissions.is_empty()
    }
}

/// The ids of the server's entities after the import, by name.
pub(super) struct Ids {
    scopes: BTreeMap<ResourceScopeName, ResourceScopeId>,
    resources: BTreeMap<ResourceName, ResourceId>,
    policies: BTreeMap<PolicyName, PolicyId>,
}

impl PlannedAuthorization {
    /// Whether the import writes or deletes anything of the resource server.
    pub(super) fn changes(&self) -> bool {
        let changed = |outcome: Outcome| outcome != Outcome::Unchanged;
        self.scopes.iter().any(|scope| changed(scope.outcome()))
            || self
                .resources
                .iter()
                .any(|resource| changed(resource.outcome()))
            || self.policies.iter().any(|policy| changed(policy.outcome()))
            || self
                .permissions
                .iter()
                .any(|permission| changed(permission.outcome()))
            || !self.left_out.is_empty()
    }

    /// Scopes, resources, policies without their members, then their members, permissions,
    /// and last what the document leaves out.
    pub(super) fn steps(&self) -> Vec<Step> {
        let server = self.server;
        let scopes = writes(
            &self.scopes,
            Step::CreateResourceScope,
            Step::UpdateResourceScope,
        );
        let resources = writes(&self.resources, Step::CreateResource, Step::UpdateResource);
        let new_policies = self
            .policies
            .iter()
            .filter_map(Written::creation)
            .map(Step::CreatePolicy);
        let linked_policies = self
            .policies
            .iter()
            .filter_map(Written::update)
            .map(Step::UpdatePolicy);
        let permissions = writes(
            &self.permissions,
            Step::CreateResourcePermission,
            Step::UpdateResourcePermission,
        );
        let deletions = self
            .left_out
            .permissions
            .iter()
            .map(|id| Step::DeleteResourcePermission(server, *id))
            .chain(
                self.left_out
                    .policies
                    .iter()
                    .map(|id| Step::DeletePolicy(server.owner(), *id)),
            )
            .chain(
                self.left_out
                    .resources
                    .iter()
                    .map(|id| Step::DeleteResource(server, *id)),
            )
            .chain(
                self.left_out
                    .scopes
                    .iter()
                    .map(|id| Step::DeleteResourceScope(server, *id)),
            );
        scopes
            .into_iter()
            .chain(resources)
            .chain(new_policies)
            .chain(linked_policies)
            .chain(permissions)
            .chain(deletions)
            .collect()
    }
}
