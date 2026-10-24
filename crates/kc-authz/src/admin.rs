use std::collections::BTreeSet;

use kc_model::authz::{
    AdminPermission, ClientAccess, Effect, Grant, GroupAccess, OrganizationAccess, Policy,
    RoleAccess, Targets, UserAccess,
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

    /// The decision of the most specific permissions that cover `request` and apply to
    /// `identity` (their policies permit it); a denial among them wins. `None` when no
    /// permission does: the request is neither permitted nor refused by permissions.
    pub fn decide(&self, identity: &Identity, request: &AccessRequest) -> Option<Decision> {
        levels(request).iter().find_map(|level| {
            let effects: Vec<Effect> = self
                .permissions
                .iter()
                .filter(|permission| level(&permission.grant))
                .filter(|permission| {
                    self.policies
                        .decide(&permission.policies, permission.strategy, identity)
                        .permits()
                })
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
        AccessRequest::Group { group, access } => owned(*group, *access, |grant| match grant {
            Grant::Groups { groups, access } => Some((groups, access)),
            _ => None,
        }),
        AccessRequest::Client { client, access } => owned(*client, *access, |grant| match grant {
            Grant::Clients { clients, access } => Some((clients, access)),
            _ => None,
        }),
        AccessRequest::Role { role, access } => owned(*role, *access, |grant| match grant {
            Grant::Roles { roles, access } => Some((roles, access)),
            _ => None,
        }),
        AccessRequest::Organization {
            organization,
            access,
        } => owned(*organization, *access, |grant| match grant {
            Grant::Organizations {
                organizations,
                access,
            } => Some((organizations, access)),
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
                users,
                access: allowed,
            } => {
                allowed.contains(&access)
                    && match users {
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
                groups: Targets::Only(ids),
                access: allowed,
            } => gives(allowed) && !ids.is_disjoint(&groups),
            _ => false,
        })
    };
    let any_group: Level<'_> = Box::new(move |grant| match grant {
        Grant::Groups {
            groups: Targets::All,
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

#[cfg(test)]
mod tests;
