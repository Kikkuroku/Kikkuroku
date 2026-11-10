use kc_model::authz::{
    AdminPermission, Grant, GroupTargets, Policy, PolicyRule, RoleRequirement, ScopeRequirement,
};

use crate::transfer::document::{
    GrantDocument, GroupTargetsDocument, PermissionDocument, PolicyDocument, RuleDocument,
};

use super::{Keys, keyed, keyed_targets};

impl Keys {
    pub(in crate::transfer::export) fn policy(&self, policy: &Policy) -> PolicyDocument {
        let rule = match &policy.rule {
            PolicyRule::Users(users) => RuleDocument::Users(keyed(&self.users, users)),
            PolicyRule::Clients(clients) => RuleDocument::Clients(keyed(&self.clients, clients)),
            PolicyRule::Roles(roles) => {
                let of = |wanted: RoleRequirement| {
                    let ids = roles
                        .iter()
                        .filter(|(_, requirement)| **requirement == wanted)
                        .map(|(id, _)| *id)
                        .collect();
                    self.role_refs(&ids)
                };
                RuleDocument::Roles {
                    required: of(RoleRequirement::Required),
                    optional: of(RoleRequirement::Optional),
                }
            }
            PolicyRule::Groups(groups) => RuleDocument::Groups(
                groups
                    .iter()
                    .filter_map(|(id, reach)| Some((self.groups.get(id)?.clone(), *reach)))
                    .collect(),
            ),
            PolicyRule::ClientScopes(scopes) => {
                let of = |wanted: ScopeRequirement| {
                    let ids = scopes
                        .iter()
                        .filter(|(_, requirement)| **requirement == wanted)
                        .map(|(id, _)| *id)
                        .collect();
                    keyed(&self.scopes, &ids)
                };
                RuleDocument::ClientScopes {
                    required: of(ScopeRequirement::Required),
                    optional: of(ScopeRequirement::Optional),
                }
            }
            PolicyRule::Organizations(organizations) => {
                RuleDocument::Organizations(keyed(&self.organizations, organizations))
            }
            PolicyRule::Claim(claim) => RuleDocument::Claim(claim.clone()),
            PolicyRule::Time(window) => RuleDocument::Time(*window),
            PolicyRule::Aggregate { policies, strategy } => RuleDocument::Aggregate {
                policies: keyed(&self.policies, policies),
                strategy: *strategy,
            },
        };
        PolicyDocument {
            name: policy.name.clone(),
            description: policy.description.clone(),
            logic: policy.logic,
            rule,
        }
    }

    pub(in crate::transfer::export) fn permission(
        &self,
        permission: &AdminPermission,
    ) -> PermissionDocument {
        let grant = match &permission.grant {
            Grant::Users { targets, access } => GrantDocument::Users {
                targets: keyed_targets(&self.users, targets),
                access: access.clone(),
            },
            Grant::Groups { targets, access } => GrantDocument::Groups {
                targets: match targets {
                    GroupTargets::All => GroupTargetsDocument::All,
                    GroupTargets::Only(ids) => GroupTargetsDocument::Only(keyed(&self.groups, ids)),
                    GroupTargets::Subtrees(ids) => {
                        GroupTargetsDocument::Subtrees(keyed(&self.groups, ids))
                    }
                },
                access: access.clone(),
            },
            Grant::Clients { targets, access } => GrantDocument::Clients {
                targets: keyed_targets(&self.clients, targets),
                access: access.clone(),
            },
            Grant::Roles { targets, access } => GrantDocument::Roles {
                targets: keyed_targets(&self.roles, targets),
                access: access.clone(),
            },
            Grant::Organizations { targets, access } => GrantDocument::Organizations {
                targets: keyed_targets(&self.organizations, targets),
                access: access.clone(),
            },
        };
        PermissionDocument {
            name: permission.name.clone(),
            description: permission.description.clone(),
            grant,
            effect: permission.effect,
            policies: keyed(&self.policies, &permission.policies),
            strategy: permission.strategy,
        }
    }
}
