//! What a resource server's permissions decide about who asks for access to its resources. Pure:
//! the caller loads the server's resources, permissions and policies and gathers the identity.

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};

use kc_model::authz::Policy;
use kc_model::resource_server::{
    Enforcement, Protects, Resource, ResourcePermission, ResourceServer,
};
use kc_model::{PolicyId, ResourceId, ResourcePermissionId, ResourceScopeId};

use crate::decision::{Decision, decide_by};
use crate::identity::Identity;
use crate::policy::{CompileError, Policies};

/// Access someone asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Requested {
    /// The resource with every scope of it.
    Resource(ResourceId),
    /// These scopes of the resource; scopes it does not have are left out.
    ResourceScopes(ResourceId, BTreeSet<ResourceScopeId>),
    /// These scopes of every resource having one of them.
    Scopes(BTreeSet<ResourceScopeId>),
}

/// What a permission decided, and what each of its policies decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionDecision {
    pub permission: ResourcePermissionId,
    pub decision: Decision,
    /// A policy missing from the server's denies.
    pub policies: BTreeMap<PolicyId, Decision>,
}

/// Why access was decided as it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    /// The server enforces no permissions.
    NotEnforced,
    /// No permission covers the access; the server's enforcement decided.
    Uncovered,
    /// The permissions covering the access, combined by the server's strategy.
    Permissions(Vec<PermissionDecision>),
}

/// A decision about access and why it was made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessDecision {
    pub decision: Decision,
    pub reason: Reason,
}

/// The decisions about one resource: for a resource without scopes the resource itself, for
/// one with scopes each scope asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceDecision {
    Unscoped {
        resource: ResourceId,
        access: AccessDecision,
    },
    Scoped {
        resource: ResourceId,
        scopes: BTreeMap<ResourceScopeId, AccessDecision>,
    },
}

impl ResourceDecision {
    pub const fn resource(&self) -> ResourceId {
        match self {
            Self::Unscoped { resource, .. } | Self::Scoped { resource, .. } => *resource,
        }
    }

    /// The scopes granted; empty for a resource without scopes.
    pub fn granted_scopes(&self) -> BTreeSet<ResourceScopeId> {
        match self {
            Self::Unscoped { .. } => BTreeSet::new(),
            Self::Scoped { scopes, .. } => scopes
                .iter()
                .filter(|(_, access)| access.decision.permits())
                .map(|(scope, _)| *scope)
                .collect(),
        }
    }

    /// Whether any access to the resource was granted.
    pub fn granted(&self) -> bool {
        match self {
            Self::Unscoped { access, .. } => access.decision.permits(),
            Self::Scoped { scopes, .. } => scopes.values().any(|access| access.decision.permits()),
        }
    }
}

/// Access granted to a resource: the resource, and the scopes granted if it has any.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Granted {
    pub resource: ResourceId,
    pub scopes: BTreeSet<ResourceScopeId>,
}

/// The decisions about every resource asked for, by resource id.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Evaluation {
    pub resources: Vec<ResourceDecision>,
}

impl Evaluation {
    /// The resources granted, each with its granted scopes.
    pub fn granted(&self) -> Vec<Granted> {
        self.resources
            .iter()
            .filter(|decision| decision.granted())
            .map(|decision| Granted {
                resource: decision.resource(),
                scopes: decision.granted_scopes(),
            })
            .collect()
    }
}

/// A resource server's settings, resources, permissions and policies, compiled for deciding.
#[derive(Debug, Clone)]
pub struct Protection {
    settings: ResourceServer,
    resources: BTreeMap<ResourceId, Resource>,
    permissions: Vec<ResourcePermission>,
    policies: Policies,
}

impl Protection {
    /// Fails like [`Policies::compile`] for the server's policies.
    pub fn compile(
        settings: ResourceServer,
        resources: impl IntoIterator<Item = Resource>,
        permissions: Vec<ResourcePermission>,
        policies: &[Policy],
    ) -> Result<Self, CompileError> {
        Ok(Self {
            settings,
            resources: resources
                .into_iter()
                .map(|resource| (resource.id, resource))
                .collect(),
            permissions,
            policies: Policies::compile(policies)?,
        })
    }

    /// The decisions about `requested` for `identity`; nothing asked for means every resource.
    /// Resources the server does not have are left out.
    pub fn evaluate(&self, identity: &Identity, requested: &[Requested]) -> Evaluation {
        let asked = self.asked(requested);
        Evaluation {
            resources: asked
                .iter()
                .filter_map(|(id, scopes)| {
                    self.resources
                        .get(id)
                        .map(|resource| self.decide_resource(identity, resource, scopes))
                })
                .collect(),
        }
    }

    /// The resources asked for, each with the scopes of it asked for.
    fn asked(&self, requested: &[Requested]) -> BTreeMap<ResourceId, BTreeSet<ResourceScopeId>> {
        let everything = || {
            self.resources
                .values()
                .map(|resource| (resource.id, resource.scopes.clone()))
                .collect::<Vec<_>>()
        };
        let wanted: Vec<(ResourceId, BTreeSet<ResourceScopeId>)> = if requested.is_empty() {
            everything()
        } else {
            requested
                .iter()
                .flat_map(|request| self.resolved(request))
                .collect()
        };
        let resources: BTreeSet<ResourceId> =
            wanted.iter().map(|(resource, _)| *resource).collect();
        resources
            .into_iter()
            .map(|resource| {
                let scopes = wanted
                    .iter()
                    .filter(|(asked, _)| *asked == resource)
                    .flat_map(|(_, scopes)| scopes.iter().copied())
                    .collect();
                (resource, scopes)
            })
            .collect()
    }

    /// The resources `request` is about, each with the scopes of it asked for; a resource
    /// asked for with none of its scopes is left out.
    fn resolved(&self, request: &Requested) -> Vec<(ResourceId, BTreeSet<ResourceScopeId>)> {
        let of = |resource: &Resource, scopes: &BTreeSet<ResourceScopeId>| {
            let kept: BTreeSet<ResourceScopeId> =
                resource.scopes.intersection(scopes).copied().collect();
            (!kept.is_empty()).then_some((resource.id, kept))
        };
        match request {
            Requested::Resource(id) => self
                .resources
                .get(id)
                .map(|resource| (resource.id, resource.scopes.clone()))
                .into_iter()
                .collect(),
            Requested::ResourceScopes(id, scopes) => self
                .resources
                .get(id)
                .and_then(|resource| of(resource, scopes))
                .into_iter()
                .collect(),
            Requested::Scopes(scopes) => self
                .resources
                .values()
                .filter_map(|resource| of(resource, scopes))
                .collect(),
        }
    }

    fn decide_resource(
        &self,
        identity: &Identity,
        resource: &Resource,
        scopes: &BTreeSet<ResourceScopeId>,
    ) -> ResourceDecision {
        if resource.scopes.is_empty() {
            ResourceDecision::Unscoped {
                resource: resource.id,
                access: self.decide_access(identity, |protects| match protects {
                    Protects::Resources(selection) => selection.covers(resource),
                    Protects::Scopes { .. } => false,
                }),
            }
        } else {
            ResourceDecision::Scoped {
                resource: resource.id,
                scopes: scopes
                    .iter()
                    .map(|scope| {
                        let access = self.decide_access(identity, |protects| {
                            covers_scope(protects, resource, *scope)
                        });
                        (*scope, access)
                    })
                    .collect(),
            }
        }
    }

    /// The decision of the permissions protecting what `covers` picks, under the server's
    /// enforcement and strategy.
    fn decide_access(
        &self,
        identity: &Identity,
        covers: impl Fn(&Protects) -> bool,
    ) -> AccessDecision {
        match self.settings.enforcement {
            Enforcement::Disabled => AccessDecision {
                decision: Decision::Permit,
                reason: Reason::NotEnforced,
            },
            Enforcement::Enforcing | Enforcement::Permissive => {
                let decided: Vec<PermissionDecision> = self
                    .permissions
                    .iter()
                    .filter(|permission| covers(&permission.protects))
                    .map(|permission| self.decide_permission(identity, permission))
                    .collect();
                if decided.is_empty() {
                    AccessDecision {
                        decision: Decision::of(
                            self.settings.enforcement == Enforcement::Permissive,
                        ),
                        reason: Reason::Uncovered,
                    }
                } else {
                    AccessDecision {
                        decision: decide_by(
                            self.settings.strategy,
                            decided.iter().map(|permission| permission.decision),
                        ),
                        reason: Reason::Permissions(decided),
                    }
                }
            }
        }
    }

    fn decide_permission(
        &self,
        identity: &Identity,
        permission: &ResourcePermission,
    ) -> PermissionDecision {
        let policies: BTreeMap<PolicyId, Decision> = permission
            .policies
            .iter()
            .map(|id| {
                let decision = self
                    .policies
                    .get(*id)
                    .map_or(Decision::Deny, |policy| policy.decide(identity));
                (*id, decision)
            })
            .collect();
        PermissionDecision {
            permission: permission.id,
            decision: decide_by(permission.strategy, policies.values().copied()),
            policies,
        }
    }
}

/// Whether `protects` covers `scope` of `resource`: a permission on the resource covers every
/// scope of it.
fn covers_scope(protects: &Protects, resource: &Resource, scope: ResourceScopeId) -> bool {
    match protects {
        Protects::Resources(selection) => selection.covers(resource),
        Protects::Scopes { scopes, resources } => {
            scopes.contains(&scope) && resources.covers(resource)
        }
    }
}
