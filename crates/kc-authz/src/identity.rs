use std::collections::BTreeSet;

use kc_model::authz::GroupReach;
use kc_model::{ClientId, GroupId, RoleId, Timestamp, UserId};

/// What policies know about who asks, gathered before deciding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    user: Option<UserId>,
    client: Option<ClientId>,
    roles: BTreeSet<RoleId>,
    groups: BTreeSet<GroupId>,
    lineage: BTreeSet<GroupId>,
    at: Timestamp,
}

impl Identity {
    /// Someone asking at `at`, with no user, client, roles or groups yet.
    pub const fn new(at: Timestamp) -> Self {
        Self {
            user: None,
            client: None,
            roles: BTreeSet::new(),
            groups: BTreeSet::new(),
            lineage: BTreeSet::new(),
            at,
        }
    }

    #[must_use]
    pub fn with_user(self, user: UserId) -> Self {
        Self {
            user: Some(user),
            ..self
        }
    }

    #[must_use]
    pub fn with_client(self, client: ClientId) -> Self {
        Self {
            client: Some(client),
            ..self
        }
    }

    /// The effective roles: mapped to the user or a group of theirs, composites expanded.
    #[must_use]
    pub fn with_roles(self, roles: impl IntoIterator<Item = RoleId>) -> Self {
        Self {
            roles: roles.into_iter().collect(),
            ..self
        }
    }

    /// The groups the user is a direct member of, and every ancestor of them.
    #[must_use]
    pub fn with_groups(
        self,
        groups: impl IntoIterator<Item = GroupId>,
        ancestors: impl IntoIterator<Item = GroupId>,
    ) -> Self {
        let groups: BTreeSet<GroupId> = groups.into_iter().collect();
        let lineage = groups.iter().copied().chain(ancestors).collect();
        Self {
            groups,
            lineage,
            ..self
        }
    }

    pub const fn user(&self) -> Option<UserId> {
        self.user
    }

    pub const fn client(&self) -> Option<ClientId> {
        self.client
    }

    pub fn holds(&self, role: RoleId) -> bool {
        self.roles.contains(&role)
    }

    /// Whether the user is a member of `group`, or with [`GroupReach::Subtree`] of a group
    /// below it.
    pub fn belongs_to(&self, group: GroupId, reach: GroupReach) -> bool {
        match reach {
            GroupReach::Group => self.groups.contains(&group),
            GroupReach::Subtree => self.lineage.contains(&group),
        }
    }

    pub const fn at(&self) -> Timestamp {
        self.at
    }
}
