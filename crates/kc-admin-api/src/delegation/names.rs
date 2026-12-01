use std::collections::{BTreeMap, BTreeSet};
use std::iter;

use kc_model::authz::{GroupReach, Policy, PolicyRule};
use kc_model::{ClientId, ClientScopeId, GroupId, PolicyId, RoleId};

/// What policies name, whatever their logic: holding or losing it may change whom they select.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Names {
    pub(super) roles: BTreeSet<RoleId>,
    /// Groups whose members are selected, whatever the reach.
    pub(super) groups: BTreeSet<GroupId>,
    /// Groups whose members of subgroups are selected too.
    pub(super) subtrees: BTreeSet<GroupId>,
    pub(super) clients: BTreeSet<ClientId>,
    pub(super) client_scopes: BTreeSet<ClientScopeId>,
}

impl Names {
    /// What the policies `roots` among `policies` name, themselves or through aggregates.
    pub(super) fn of(policies: &[Policy], roots: BTreeSet<PolicyId>) -> Self {
        let by_id: BTreeMap<PolicyId, &Policy> =
            policies.iter().map(|policy| (policy.id, policy)).collect();
        iter::successors(Some((roots.clone(), roots)), |(seen, level)| {
            let next: BTreeSet<PolicyId> = level
                .iter()
                .filter_map(|id| by_id.get(id))
                .filter_map(|policy| match &policy.rule {
                    PolicyRule::Aggregate { policies, .. } => Some(policies),
                    _ => None,
                })
                .flatten()
                .filter(|id| !seen.contains(*id))
                .copied()
                .collect();
            (!next.is_empty()).then(|| (seen.union(&next).copied().collect(), next))
        })
        .flat_map(|(_, level)| level)
        .filter_map(|id| by_id.get(&id))
        .fold(Self::default(), |names, policy| names.with(&policy.rule))
    }

    fn with(self, rule: &PolicyRule) -> Self {
        match rule {
            PolicyRule::Roles(roles) => Self {
                roles: self
                    .roles
                    .into_iter()
                    .chain(roles.keys().copied())
                    .collect(),
                ..self
            },
            PolicyRule::Groups(groups) => Self {
                groups: self
                    .groups
                    .into_iter()
                    .chain(groups.keys().copied())
                    .collect(),
                subtrees: self
                    .subtrees
                    .into_iter()
                    .chain(
                        groups
                            .iter()
                            .filter(|(_, reach)| **reach == GroupReach::Subtree)
                            .map(|(group, _)| *group),
                    )
                    .collect(),
                ..self
            },
            PolicyRule::Clients(clients) => Self {
                clients: self
                    .clients
                    .into_iter()
                    .chain(clients.iter().copied())
                    .collect(),
                ..self
            },
            PolicyRule::ClientScopes(scopes) => Self {
                client_scopes: self
                    .client_scopes
                    .into_iter()
                    .chain(scopes.keys().copied())
                    .collect(),
                ..self
            },
            PolicyRule::Users(_)
            | PolicyRule::Time(_)
            | PolicyRule::Organizations(_)
            | PolicyRule::Claim(_)
            | PolicyRule::Aggregate { .. } => self,
        }
    }
}

#[cfg(test)]
mod tests {
    use kc_model::authz::{DecisionStrategy, RoleRequirement};
    use kc_model::{RealmId, TenantContext, TenantId};

    use super::*;

    #[test]
    fn names_are_gathered_through_aggregates_once() {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let policy = |name: &str, rule| {
            Policy::new(PolicyId::generate(), realm, name.parse().unwrap(), rule)
        };
        let (role, other) = (RoleId::generate(), RoleId::generate());
        let (group, below) = (GroupId::generate(), GroupId::generate());
        let roles = policy(
            "roles",
            PolicyRule::Roles(BTreeMap::from([(role, RoleRequirement::Required)])),
        );
        let groups = policy(
            "groups",
            PolicyRule::Groups(BTreeMap::from([
                (group, GroupReach::Group),
                (below, GroupReach::Subtree),
            ])),
        );
        let unused = policy(
            "unused",
            PolicyRule::Roles(BTreeMap::from([(other, RoleRequirement::Required)])),
        );
        let inner = PolicyId::generate();
        let outer = Policy {
            id: PolicyId::generate(),
            ..policy(
                "outer",
                PolicyRule::Aggregate {
                    policies: BTreeSet::from([inner, groups.id]),
                    strategy: DecisionStrategy::Unanimous,
                },
            )
        };
        let cycle = Policy {
            id: inner,
            ..policy(
                "inner",
                PolicyRule::Aggregate {
                    policies: BTreeSet::from([outer.id, roles.id]),
                    strategy: DecisionStrategy::Unanimous,
                },
            )
        };
        let roots = BTreeSet::from([outer.id]);
        let names = Names::of(&[roles, groups, unused, outer, cycle], roots);
        assert_eq!(names.roles, BTreeSet::from([role]));
        assert_eq!(names.groups, BTreeSet::from([group, below]));
        assert_eq!(names.subtrees, BTreeSet::from([below]));
    }
}
