use std::collections::BTreeSet;

use kc_model::authz::GroupReach;
use kc_model::{
    ClaimPath, ClientId, ClientScopeId, GroupId, OrganizationId, RoleId, Timestamp, UserId,
};
use serde_json::{Map, Value};

/// What policies know about who asks, gathered before deciding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    user: Option<UserId>,
    client: Option<ClientId>,
    roles: BTreeSet<RoleId>,
    groups: BTreeSet<GroupId>,
    lineage: BTreeSet<GroupId>,
    organizations: BTreeSet<OrganizationId>,
    scopes: BTreeSet<ClientScopeId>,
    claims: Map<String, Value>,
    at: Timestamp,
}

impl Identity {
    /// Someone asking at `at`, with no user, client, roles, groups, organizations, scopes or
    /// claims yet.
    pub fn new(at: Timestamp) -> Self {
        Self {
            user: None,
            client: None,
            roles: BTreeSet::new(),
            groups: BTreeSet::new(),
            lineage: BTreeSet::new(),
            organizations: BTreeSet::new(),
            scopes: BTreeSet::new(),
            claims: Map::new(),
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

    /// The organizations the user is a member of.
    #[must_use]
    pub fn with_organizations(
        self,
        organizations: impl IntoIterator<Item = OrganizationId>,
    ) -> Self {
        Self {
            organizations: organizations.into_iter().collect(),
            ..self
        }
    }

    /// The client scopes granted to the request.
    #[must_use]
    pub fn with_scopes(self, scopes: impl IntoIterator<Item = ClientScopeId>) -> Self {
        Self {
            scopes: scopes.into_iter().collect(),
            ..self
        }
    }

    /// The claims of the request's token.
    #[must_use]
    pub fn with_claims(self, claims: Map<String, Value>) -> Self {
        Self { claims, ..self }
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

    pub fn member_of(&self, organization: OrganizationId) -> bool {
        self.organizations.contains(&organization)
    }

    pub fn was_granted(&self, scope: ClientScopeId) -> bool {
        self.scopes.contains(&scope)
    }

    /// The value at `path`, through nested objects.
    pub fn claim(&self, path: &ClaimPath) -> Option<&Value> {
        let (first, rest) = path.segments().split_first()?;
        rest.iter()
            .try_fold(self.claims.get(first)?, |value, segment| {
                value.as_object()?.get(segment)
            })
    }

    pub const fn at(&self) -> Timestamp {
        self.at
    }
}
