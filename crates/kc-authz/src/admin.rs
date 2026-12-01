use std::collections::BTreeSet;

use kc_model::authz::{
    AdminPermission, ClientAccess, Effect, Grant, GroupAccess, GroupTargets, OrganizationAccess,
    Policy, RoleAccess, Targets, UserAccess,
};
use kc_model::{ClientId, GroupId, OrganizationId, RoleId, UserId};

use crate::decision::Decision;
use crate::identity::Identity;
use crate::policy::{CompileError, Policies};

/// What an admin asks to do with one entity, with what deciding needs to know about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessRequest {
    User {
        user: UserId,
        /// The user's groups by distance: the direct groups first, then their parents, and so on.
        lineage: Vec<BTreeSet<GroupId>>,
        access: UserAccess,
    },
    Group {
        group: GroupId,
        /// The group's parent, its parent's parent, and so on.
        ancestors: Vec<GroupId>,
        access: GroupAccess,
    },
    Client {
        client: ClientId,
        access: ClientAccess,
    },
    Role {
        role: RoleId,
        access: RoleAccess,
    },
    Organization {
        organization: OrganizationId,
        access: OrganizationAccess,
    },
}

/// Whether a permission speaks to a request at one level of specificity.
type Level<'a> = Box<dyn Fn(&Grant) -> bool + 'a>;

/// The targets and access of a grant about entities of one type, if it is one.
type OfType<I, A> = for<'g> fn(&'g Grant) -> Option<(&'g Targets<I>, &'g BTreeSet<A>)>;

/// The fine-grained admin permissions of a realm, with their policies compiled.
#[derive(Debug, Clone, Default)]
pub struct AdminPermissions {
    policies: Policies,
    permissions: Vec<AdminPermission>,
}

impl AdminPermissions {
    pub fn compile(
        policies: &[Policy],
        permissions: Vec<AdminPermission>,
    ) -> Result<Self, CompileError> {
        Ok(Self {
            policies: Policies::compile(policies)?,
            permissions,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.permissions.is_empty()
    }

    /// The permissions that apply to `identity`: those whose policies permit it.
    pub fn applying_to(&self, identity: &Identity) -> Applicable<'_> {
        Applicable {
            permissions: self
                .permissions
                .iter()
                .filter(|permission| {
                    self.policies
                        .decide(&permission.policies, permission.strategy, identity)
                        .permits()
                })
                .collect(),
        }
    }

    /// What the permissions applying to `identity` decide about `request` (see
    /// [`Applicable::decide`]).
    pub fn decide(&self, identity: &Identity, request: &AccessRequest) -> Option<Decision> {
        self.applying_to(identity).decide(request)
    }
}

/// The permissions that apply to one admin, to decide any number of requests of theirs.
#[derive(Debug, Clone)]
pub struct Applicable<'a> {
    permissions: Vec<&'a AdminPermission>,
}

impl Applicable<'_> {
    pub fn is_empty(&self) -> bool {
        self.permissions.is_empty()
    }

    /// The permissions themselves, granting and denying.
    pub fn permissions(&self) -> impl Iterator<Item = &AdminPermission> {
        self.permissions.iter().copied()
    }

    /// The decision of the most specific permissions that cover `request`; a denial among them
    /// wins. `None` when none does: the request is neither permitted nor refused by
    /// permissions.
    pub fn decide(&self, request: &AccessRequest) -> Option<Decision> {
        levels(request).iter().find_map(|level| {
            let effects: Vec<Effect> = self
                .permissions
                .iter()
                .filter(|permission| level(&permission.grant))
                .map(|permission| permission.effect)
                .collect();
            (!effects.is_empty()).then(|| Decision::of(!effects.contains(&Effect::Deny)))
        })
    }
}

/// The levels permissions are considered at for `request`, most specific first.
fn levels(request: &AccessRequest) -> Vec<Level<'_>> {
    match request {
        AccessRequest::User {
            user,
            lineage,
            access,
        } => user_levels(*user, lineage, *access),
        AccessRequest::Group {
            group,
            ancestors,
            access,
        } => group_levels(*group, ancestors, *access),
        AccessRequest::Client { client, access } => owned(*client, *access, |grant| match grant {
            Grant::Clients { targets, access } => Some((targets, access)),
            _ => None,
        }),
        AccessRequest::Role { role, access } => owned(*role, *access, |grant| match grant {
            Grant::Roles { targets, access } => Some((targets, access)),
            _ => None,
        }),
        AccessRequest::Organization {
            organization,
            access,
        } => owned(*organization, *access, |grant| match grant {
            Grant::Organizations { targets, access } => Some((targets, access)),
            _ => None,
        }),
    }
}

/// The entity itself, then every entity of its type.
fn owned<'a, I: Ord + 'a, A: Ord + Copy + 'a>(
    id: I,
    access: A,
    of: OfType<I, A>,
) -> Vec<Level<'a>> {
    vec![
        Box::new(move |grant| {
            of(grant).is_some_and(|(targets, allowed)| {
                matches!(targets, Targets::Only(ids) if ids.contains(&id))
                    && allowed.contains(&access)
            })
        }),
        Box::new(move |grant| {
            of(grant).is_some_and(|(targets, allowed)| {
                matches!(targets, Targets::All) && allowed.contains(&access)
            })
        }),
    ]
}

/// The group itself, the subtrees of its ancestors nearest first, then every group.
fn group_levels(group: GroupId, ancestors: &[GroupId], access: GroupAccess) -> Vec<Level<'_>> {
    let allows = move |allowed: &BTreeSet<GroupAccess>| allowed.contains(&access);
    let itself: Level<'_> = Box::new(move |grant| match grant {
        Grant::Groups {
            targets: GroupTargets::Only(ids) | GroupTargets::Subtrees(ids),
            access: allowed,
        } => allows(allowed) && ids.contains(&group),
        _ => false,
    });
    let below = |ancestor: &GroupId| -> Level<'_> {
        let ancestor = *ancestor;
        Box::new(move |grant| match grant {
            Grant::Groups {
                targets: GroupTargets::Subtrees(ids),
                access: allowed,
            } => allows(allowed) && ids.contains(&ancestor),
            _ => false,
        })
    };
    let every: Level<'_> = Box::new(move |grant| match grant {
        Grant::Groups {
            targets: GroupTargets::All,
            access: allowed,
        } => allows(allowed),
        _ => false,
    });
    [itself]
        .into_iter()
        .chain(ancestors.iter().map(below))
        .chain([every])
        .collect()
}

/// The user, the user's groups nearest first (through the member access they give), every
/// group when the user is in one, then every user.
fn user_levels(user: UserId, lineage: &[BTreeSet<GroupId>], access: UserAccess) -> Vec<Level<'_>> {
    let gives = move |allowed: &BTreeSet<GroupAccess>| {
        allowed
            .iter()
            .any(|group_access| group_access.on_members() == Some(access))
    };
    let users = |all: bool| -> Level<'_> {
        Box::new(move |grant| match grant {
            Grant::Users {
                targets,
                access: allowed,
            } => {
                allowed.contains(&access)
                    && match targets {
                        Targets::All => all,
                        Targets::Only(ids) => !all && ids.contains(&user),
                    }
            }
            _ => false,
        })
    };
    let groups_at = |groups: &BTreeSet<GroupId>| -> Level<'_> {
        let groups = groups.clone();
        Box::new(move |grant| match grant {
            Grant::Groups {
                targets: GroupTargets::Only(ids) | GroupTargets::Subtrees(ids),
                access: allowed,
            } => gives(allowed) && !ids.is_disjoint(&groups),
            _ => false,
        })
    };
    let any_group: Level<'_> = Box::new(move |grant| match grant {
        Grant::Groups {
            targets: GroupTargets::All,
            access: allowed,
        } => gives(allowed),
        _ => false,
    });
    let in_a_group = lineage.iter().any(|groups| !groups.is_empty());
    [users(false)]
        .into_iter()
        .chain(lineage.iter().map(groups_at))
        .chain(in_a_group.then_some(any_group))
        .chain([users(true)])
        .collect()
}

mod explanation;
#[cfg(test)]
mod tests;

pub use self::explanation::{Covering, Explanation};
