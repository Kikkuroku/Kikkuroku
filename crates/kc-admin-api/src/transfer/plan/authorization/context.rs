use std::collections::BTreeSet;

use kc_model::EntityKind;
use kc_model::authz::{Policy, PolicyRule};
use kc_model::resource_server::{ResourceScope, ServerContext};
use kc_model::validation::{FieldPath, Validated, all, both, within};

use super::super::entities::Context;
use super::super::ids;
use super::super::written::Written;
use crate::representation::PolicyRepresentation;
use crate::transfer::document::{AuthorizationDocument, PolicyDocument, RuleDocument};
use crate::transfer::snapshot::ServerSnapshot;
use crate::vocabulary::authz as rule_member;
use crate::vocabulary::document as member;

use super::checks::{acyclic, left_out};
use super::written::{keyed, named, written_permission, written_resource, written_scope};
use super::{Ids, PlannedAuthorization};

impl Context<'_> {
    /// The authorization `document` describes for the client `server`, replacing what
    /// `current` holds.
    pub(in crate::transfer::plan) fn authorization(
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
