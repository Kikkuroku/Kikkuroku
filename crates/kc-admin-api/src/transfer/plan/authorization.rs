//! A client's authorization as resource server, written with its client: all of it with a new
//! client, replacing what the resource server held with an overwritten one.

use std::collections::{BTreeMap, BTreeSet};

use kc_authz::{CompileErrorKind, Policies};
use kc_model::authz::{Policy, PolicyRule};
use kc_model::resource_server::{
    Protects, Resource, ResourcePermission, ResourceScope, ResourceSelection, ServerContext,
};
use kc_model::validation::{FieldPath, Refused, Validated, all, both, within};
use kc_model::{
    EntityKind, Invalid, PolicyId, PolicyName, ResourceId, ResourceName, ResourcePermissionId,
    ResourceScopeId, ResourceScopeName,
};

use super::Step;
use super::entities::Context;
use super::ids;
use super::written::{Outcome, Written};
use crate::representation::{
    PolicyRepresentation, ResourcePermissionRepresentation, ResourceRepresentation,
    ResourceScopeRepresentation,
};
use crate::transfer::document::{
    AuthorizationDocument, PolicyDocument, ProtectsDocument, ResourceDocument,
    ResourcePermissionDocument, ResourceScopeDocument, RuleDocument, SelectionDocument,
};
use crate::transfer::snapshot::ServerSnapshot;
use crate::violation::Refusal;
use crate::vocabulary::authz as rule_member;
use crate::vocabulary::document as member;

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
struct LeftOut {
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
struct Ids {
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

impl Context<'_> {
    /// The authorization `document` describes for the client `server`, replacing what
    /// `current` holds.
    pub(super) fn authorization(
        &self,
        field: &FieldPath,
        server: ServerContext,
        document: &AuthorizationDocument,
        current: &ServerSnapshot,
    ) -> Validated<PlannedAuthorization> {
        let ids = Ids {
            scopes: keyed(
                &document.scopes,
                |scope| &scope.name,
                |name| {
                    current.scopes.get(name).map_or_else(
                        || ids::resource_scope(server.server(), name),
                        |scope| scope.id,
                    )
                },
            ),
            resources: keyed(
                &document.resources,
                |resource| &resource.name,
                |name| {
                    current.resources.get(name).map_or_else(
                        || ids::resource(server.server(), name),
                        |resource| resource.id,
                    )
                },
            ),
            policies: keyed(
                &document.policies,
                |policy| &policy.name,
                |name| {
                    current.policies.get(name).map_or_else(
                        || ids::server_policy(server.server(), name),
                        |policy| policy.id,
                    )
                },
            ),
        };
        let scopes: Vec<Written<ResourceScope>> = document
            .scopes
            .iter()
            .map(|scope| written_scope(server, scope, &ids, current))
            .collect();
        let resources = all(document
            .resources
            .iter()
            .enumerate()
            .map(|(index, resource)| {
                let at = field.at(member::RESOURCES).index(index);
                written_resource(server, resource, &ids, current, &at)
            }));
        let policies = all(document.policies.iter().enumerate().map(|(index, policy)| {
            let at = field.at(member::POLICIES).index(index);
            self.server_policy(&at, server, policy, &ids, current)
        }))
        .and_then(|policies| acyclic(field, &policies).map(|()| policies));
        let permissions =
            all(document
                .permissions
                .iter()
                .enumerate()
                .map(|(index, permission)| {
                    let at = field.at(member::PERMISSIONS).index(index);
                    written_permission(&at, server, permission, &ids, current)
                }));
        let (resources, (policies, permissions)) = both(resources, both(policies, permissions))?;
        Ok(PlannedAuthorization {
            server,
            scopes,
            resources,
            policies,
            permissions,
            left_out: left_out(document, current),
        })
    }

    fn server_policy(
        &self,
        field: &FieldPath,
        server: ServerContext,
        document: &PolicyDocument,
        ids: &Ids,
        current: &ServerSnapshot,
    ) -> Validated<Written<Policy>> {
        let rule = match &document.rule {
            RuleDocument::Aggregate { policies, strategy } => {
                let at = field
                    .at(member::RULE)
                    .at(rule_member::AGGREGATE)
                    .at(rule_member::POLICIES);
                named(&ids.policies, policies, &at, EntityKind::Policy).map(|policies| {
                    PolicyRule::Aggregate {
                        policies,
                        strategy: *strategy,
                    }
                })
            }
            rule => self.rule(&field.at(member::RULE), rule),
        }?;
        let existing = current.policies.get(&document.name).cloned();
        let id = ids
            .policies
            .get(&document.name)
            .copied()
            .unwrap_or_else(|| ids::server_policy(server.server(), &document.name));
        let base = existing.clone().unwrap_or_else(|| {
            Policy::new(id, server.realm(), document.name.clone(), rule.clone())
                .with_owner(server.owner())
        });
        let complete = PolicyRepresentation {
            id: None,
            name: document.name.clone(),
            description: document.description.clone(),
            logic: document.logic,
            rule,
        }
        .apply(&base)
        .map_err(|errors| within(field, errors))?;
        let unlinked = match &complete.rule {
            PolicyRule::Aggregate { strategy, .. } => Policy {
                rule: PolicyRule::Aggregate {
                    policies: BTreeSet::new(),
                    strategy: *strategy,
                },
                ..complete.clone()
            },
            _ => complete.clone(),
        };
        Ok(Written {
            bare: unlinked,
            complete,
            current: existing,
        })
    }
}

/// The id of each entity `entities` names, by `name`, from `id`.
fn keyed<T, N: Ord + Clone, I>(
    entities: &[T],
    name: impl Fn(&T) -> &N,
    id: impl Fn(&N) -> I,
) -> BTreeMap<N, I> {
    entities
        .iter()
        .map(|entity| (name(entity).clone(), id(name(entity))))
        .collect()
}

/// The ids of `wanted` among `known`, or a refusal at `field` for each unknown name.
fn named<N: Ord + ToString, I: Copy + Ord>(
    known: &BTreeMap<N, I>,
    wanted: &BTreeSet<N>,
    field: &FieldPath,
    kind: EntityKind,
) -> Validated<BTreeSet<I>> {
    all(wanted.iter().map(|name| {
        known.get(name).copied().ok_or_else(|| {
            vec![Refused::new(
                field.at(name.to_string()),
                Invalid::Unknown { kind },
            )]
        })
    }))
    .map(|ids| ids.into_iter().collect())
}

fn written_scope(
    server: ServerContext,
    document: &ResourceScopeDocument,
    ids: &Ids,
    current: &ServerSnapshot,
) -> Written<ResourceScope> {
    let existing = current.scopes.get(&document.name).cloned();
    let id = ids
        .scopes
        .get(&document.name)
        .copied()
        .unwrap_or_else(|| ids::resource_scope(server.server(), &document.name));
    let base = existing
        .clone()
        .unwrap_or_else(|| ResourceScope::new(id, server, document.name.clone()));
    let complete = ResourceScopeRepresentation {
        id: None,
        name: document.name.clone(),
        display_name: document.display_name.clone(),
        icon_uri: document.icon_uri.clone(),
    }
    .apply(&base);
    Written::whole(complete, existing)
}

fn written_resource(
    server: ServerContext,
    document: &ResourceDocument,
    ids: &Ids,
    current: &ServerSnapshot,
    field: &FieldPath,
) -> Validated<Written<Resource>> {
    let scopes = named(
        &ids.scopes,
        &document.scopes,
        &field.at(member::SCOPES),
        EntityKind::ResourceScope,
    )?;
    let existing = current.resources.get(&document.name).cloned();
    let id = ids
        .resources
        .get(&document.name)
        .copied()
        .unwrap_or_else(|| ids::resource(server.server(), &document.name));
    let base = existing
        .clone()
        .unwrap_or_else(|| Resource::new(id, server, document.name.clone()));
    let complete = ResourceRepresentation {
        id: None,
        name: document.name.clone(),
        display_name: document.display_name.clone(),
        kind: document.kind.clone(),
        uris: document.uris.clone(),
        scopes,
        icon_uri: document.icon_uri.clone(),
        attributes: document.attributes.clone(),
    }
    .apply(&base);
    Ok(Written::whole(complete, existing))
}

fn written_permission(
    field: &FieldPath,
    server: ServerContext,
    document: &ResourcePermissionDocument,
    ids: &Ids,
    current: &ServerSnapshot,
) -> Validated<Written<ResourcePermission>> {
    let at = field.at(member::PROTECTS);
    let selection = |selection: &SelectionDocument, at: FieldPath| match selection {
        SelectionDocument::All => Ok(ResourceSelection::All),
        SelectionDocument::Only(names) => {
            named(&ids.resources, names, &at, EntityKind::Resource).map(ResourceSelection::Only)
        }
        SelectionDocument::OfType(kind) => Ok(ResourceSelection::OfType(kind.clone())),
    };
    let protects = match &document.protects {
        ProtectsDocument::Resources(resources) => {
            selection(resources, at.at(member::RESOURCES)).map(Protects::Resources)
        }
        ProtectsDocument::Scopes { scopes, resources } => both(
            named(
                &ids.scopes,
                scopes,
                &at.at(member::SCOPES).at(member::SCOPES),
                EntityKind::ResourceScope,
            ),
            selection(resources, at.at(member::SCOPES).at(member::RESOURCES)),
        )
        .map(|(scopes, resources)| Protects::Scopes { scopes, resources }),
    };
    let policies = named(
        &ids.policies,
        &document.policies,
        &field.at(member::POLICIES),
        EntityKind::Policy,
    );
    let (protects, policies) = both(protects, policies)?;
    let existing = current.permissions.get(&document.name).cloned();
    let base = existing.clone().unwrap_or_else(|| {
        ResourcePermission::new(
            ids::resource_permission(server.server(), &document.name),
            server,
            document.name.clone(),
            protects.clone(),
            policies.iter().copied(),
        )
    });
    let complete = ResourcePermissionRepresentation {
        id: None,
        name: document.name.clone(),
        description: document.description.clone(),
        protects,
        policies,
        strategy: document.strategy,
    }
    .apply(&base)
    .map_err(|errors| within(field, errors))?;
    Ok(Written::whole(complete, existing))
}

/// Fails when an aggregate among `policies` contains itself.
fn acyclic(field: &FieldPath, policies: &[Written<Policy>]) -> Validated<()> {
    let complete: Vec<Policy> = policies
        .iter()
        .map(|policy| policy.complete.clone())
        .collect();
    Policies::compile(&complete).map(|_| ()).map_err(|error| {
        let at = field.at(member::POLICIES);
        vec![match error.kind() {
            CompileErrorKind::Cycle => Refused::new(at, Refusal::PolicyCycle),
            CompileErrorKind::Unknown => Refused::new(
                at,
                Invalid::Unknown {
                    kind: EntityKind::Policy,
                },
            ),
        }]
    })
}

/// What `current` holds that `document` leaves out.
fn left_out(document: &AuthorizationDocument, current: &ServerSnapshot) -> LeftOut {
    LeftOut {
        scopes: unnamed(
            &current.scopes,
            document.scopes.iter().map(|scope| &scope.name),
            |scope| scope.id,
        ),
        resources: unnamed(
            &current.resources,
            document.resources.iter().map(|resource| &resource.name),
            |resource| resource.id,
        ),
        policies: unnamed(
            &current.policies,
            document.policies.iter().map(|policy| &policy.name),
            |policy| policy.id,
        ),
        permissions: unnamed(
            &current.permissions,
            document
                .permissions
                .iter()
                .map(|permission| &permission.name),
            |permission| permission.id,
        ),
    }
}

/// The ids of what `held` has under names `named` leaves out.
fn unnamed<'a, N: Ord + 'a, T, I>(
    held: &BTreeMap<N, T>,
    named: impl Iterator<Item = &'a N>,
    id: impl Fn(&T) -> I,
) -> Vec<I> {
    let named: BTreeSet<&N> = named.collect();
    held.iter()
        .filter(|(name, _)| !named.contains(name))
        .map(|(_, entity)| id(entity))
        .collect()
}

/// The creations and updates of `written`.
fn writes<T: Clone + PartialEq>(
    written: &[Written<T>],
    creation: impl Fn(T) -> Step,
    update: impl Fn(T) -> Step,
) -> Vec<Step> {
    written
        .iter()
        .flat_map(|written| {
            written
                .creation()
                .map(&creation)
                .into_iter()
                .chain(written.update().map(&update))
        })
        .collect()
}
