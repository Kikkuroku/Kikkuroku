//! A document's policies and admin permissions, built against the realm with their references
//! resolved by natural key.

use std::collections::BTreeSet;

use kc_authz::{CompileErrorKind, Policies};
use kc_model::authz::{
    AdminPermission, Grant, GroupTargets, Policy, PolicyRule, RoleRequirement, ScopeRequirement,
    Targets,
};
use kc_model::validation::{FieldPath, Validated, all, both, within};

use super::entities::Context;
use super::ids;
use super::leftovers::Leftovers;
use super::written::Written;
use crate::representation::{AdminPermissionRepresentation, PolicyRepresentation, compile_refusal};
use crate::transfer::document::{
    GrantDocument, GroupTargetsDocument, PermissionDocument, PolicyDocument, RuleDocument,
};
use crate::transfer::snapshot::Snapshot;
use crate::vocabulary::authz as rule_member;
use crate::vocabulary::document as member;

/// `targets` with their keys resolved by `resolve`.
fn resolved<K: Ord, I: Ord>(
    targets: &Targets<K>,
    resolve: impl FnOnce(&BTreeSet<K>) -> Validated<BTreeSet<I>>,
) -> Validated<Targets<I>> {
    match targets {
        Targets::All => Ok(Targets::All),
        Targets::Only(keys) => resolve(keys).map(Targets::Only),
    }
}

impl Context<'_> {
    /// The policy `document` describes, replacing the realm's of the same name. A new aggregate
    /// is created without members first, as they may be new too.
    pub(super) fn policy(
        &self,
        field: &FieldPath,
        document: &PolicyDocument,
    ) -> Validated<Written<Policy>> {
        let current = self.snapshot.policies.get(&document.name).cloned();
        let rule = self.rule(&field.at(member::RULE), &document.rule)?;
        let starting = current.clone().unwrap_or_else(|| {
            Policy::new(
                ids::policy(self.snapshot.realm.id, &document.name),
                self.snapshot.realm.context(),
                document.name.clone(),
                rule.clone(),
            )
        });
        let complete = PolicyRepresentation {
            id: None,
            name: document.name.clone(),
            description: document.description.clone(),
            logic: document.logic,
            rule,
        }
        .apply(&starting)
        .map_err(|errors| within(field, errors))?;
        let bare = match &complete.rule {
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
            bare,
            complete,
            current,
        })
    }

    pub(super) fn rule(&self, field: &FieldPath, rule: &RuleDocument) -> Validated<PolicyRule> {
        let names = &self.names;
        match rule {
            RuleDocument::Users(users) => names
                .users(users, &field.at(rule_member::USERS))
                .map(PolicyRule::Users),
            RuleDocument::Clients(clients) => names
                .clients(clients, &field.at(rule_member::CLIENTS))
                .map(PolicyRule::Clients),
            RuleDocument::Roles { required, optional } => {
                let at = field.at(rule_member::ROLES);
                let required = names.roles(required, &at.at(member::REQUIRED));
                let optional = names.roles(optional, &at.at(member::OPTIONAL));
                both(required, optional).map(|(required, optional)| {
                    let optional = optional
                        .into_iter()
                        .map(|role| (role, RoleRequirement::Optional));
                    let required = required
                        .into_iter()
                        .map(|role| (role, RoleRequirement::Required));
                    PolicyRule::Roles(optional.chain(required).collect())
                })
            }
            RuleDocument::Groups(groups) => {
                let at = field.at(rule_member::GROUPS);
                all(groups
                    .iter()
                    .map(|(path, reach)| names.group_at(path, &at).map(|group| (group, *reach))))
                .map(|groups| PolicyRule::Groups(groups.into_iter().collect()))
            }
            RuleDocument::ClientScopes { required, optional } => {
                let at = field.at(rule_member::CLIENT_SCOPES);
                let required = names.scopes(required, &at.at(member::REQUIRED));
                let optional = names.scopes(optional, &at.at(member::OPTIONAL));
                both(required, optional).map(|(required, optional)| {
                    let optional = optional
                        .into_iter()
                        .map(|scope| (scope, ScopeRequirement::Optional));
                    let required = required
                        .into_iter()
                        .map(|scope| (scope, ScopeRequirement::Required));
                    PolicyRule::ClientScopes(optional.chain(required).collect())
                })
            }
            RuleDocument::Organizations(aliases) => names
                .organizations(aliases, &field.at(rule_member::ORGANIZATIONS))
                .map(PolicyRule::Organizations),
            RuleDocument::Claim(claim) => Ok(PolicyRule::Claim(claim.clone())),
            RuleDocument::Time(window) => Ok(PolicyRule::Time(*window)),
            RuleDocument::Aggregate { policies, strategy } => names
                .policies(
                    policies,
                    &field.at(rule_member::AGGREGATE).at(rule_member::POLICIES),
                )
                .map(|policies| PolicyRule::Aggregate {
                    policies,
                    strategy: *strategy,
                }),
        }
    }

    /// The permission `document` describes, replacing the realm's of the same name.
    pub(super) fn permission(
        &self,
        field: &FieldPath,
        document: &PermissionDocument,
    ) -> Validated<Written<AdminPermission>> {
        let current = self.snapshot.permissions.get(&document.name).cloned();
        let grant = self.grant(&field.at(member::GRANT), &document.grant);
        let policies = self
            .names
            .policies(&document.policies, &field.at(member::POLICIES));
        let (grant, policies) = both(grant, policies)?;
        let base = current.clone().unwrap_or_else(|| {
            AdminPermission::new(
                ids::permission(self.snapshot.realm.id, &document.name),
                self.snapshot.realm.context(),
                document.name.clone(),
                grant.clone(),
                policies.clone(),
            )
        });
        let permission = AdminPermissionRepresentation {
            id: None,
            name: document.name.clone(),
            description: document.description.clone(),
            grant,
            effect: document.effect,
            policies,
            strategy: document.strategy,
        }
        .apply(&base)
        .map_err(|errors| within(field, errors))?;
        Ok(Written::whole(permission, current))
    }

    fn grant(&self, field: &FieldPath, grant: &GrantDocument) -> Validated<Grant> {
        let known = &self.names;
        let targets = |kind: &str| field.at(kind).at(member::TARGETS);
        match grant {
            GrantDocument::Users {
                targets: wanted,
                access,
            } => {
                let at = targets(rule_member::USERS);
                resolved(wanted, |users| known.users(users, &at)).map(|targets| Grant::Users {
                    targets,
                    access: access.clone(),
                })
            }
            GrantDocument::Groups {
                targets: wanted,
                access,
            } => {
                let at = targets(rule_member::GROUPS);
                let resolved = match wanted {
                    GroupTargetsDocument::All => Ok(GroupTargets::All),
                    GroupTargetsDocument::Only(paths) => {
                        known.group_paths(paths, &at).map(GroupTargets::Only)
                    }
                    GroupTargetsDocument::Subtrees(paths) => {
                        known.group_paths(paths, &at).map(GroupTargets::Subtrees)
                    }
                };
                resolved.map(|targets| Grant::Groups {
                    targets,
                    access: access.clone(),
                })
            }
            GrantDocument::Clients {
                targets: wanted,
                access,
            } => {
                let at = targets(rule_member::CLIENTS);
                resolved(wanted, |clients| known.clients(clients, &at)).map(|targets| {
                    Grant::Clients {
                        targets,
                        access: access.clone(),
                    }
                })
            }
            GrantDocument::Roles {
                targets: wanted,
                access,
            } => {
                let at = targets(rule_member::ROLES);
                resolved(wanted, |roles| known.each_role(roles, &at)).map(|targets| Grant::Roles {
                    targets,
                    access: access.clone(),
                })
            }
            GrantDocument::Organizations {
                targets: wanted,
                access,
            } => {
                let at = targets(rule_member::ORGANIZATIONS);
                resolved(wanted, |aliases| known.organizations(aliases, &at)).map(|targets| {
                    Grant::Organizations {
                        targets,
                        access: access.clone(),
                    }
                })
            }
        }
    }
}

/// Fails unless the realm's policies after the import compile: no aggregate contains itself or
/// exceeds the limits of nesting and size.
pub(super) fn acyclic(
    imported: &[Written<Policy>],
    snapshot: &Snapshot,
    leftovers: &Leftovers,
) -> Validated<()> {
    let replaced: BTreeSet<_> = imported
        .iter()
        .map(|written| &written.complete.name)
        .collect();
    let after: Vec<Policy> = snapshot
        .policies
        .values()
        .filter(|policy| !replaced.contains(&policy.name) && leftovers.keeps_policy(&policy.name))
        .cloned()
        .chain(imported.iter().map(|written| written.complete.clone()))
        .collect();
    match Policies::compile(&after) {
        Err(error) if error.kind() != CompileErrorKind::Unknown => Err(vec![compile_refusal(
            FieldPath::member(member::POLICIES),
            &error,
        )]),
        Ok(_) | Err(_) => Ok(()),
    }
}
