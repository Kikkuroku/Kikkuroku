//! Authorization policies: rules about who asks, decided by `kc-authz` and combined by
//! decision strategies, for the realm's admin permissions and for resource servers.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::federation::NamePattern;
use crate::ids::{
    AdminPermissionId, ClientId, ClientScopeId, GroupId, OrganizationId, PolicyId, RealmId, RoleId,
    TenantId, UserId,
};
use crate::names::{PermissionName, PolicyName};
use crate::protocol_mapper::ClaimPath;

/// How deep aggregates nest: an aggregate of leaves has depth one.
pub const AGGREGATE_DEPTH_LIMIT: usize = 8;

/// How many policies one aggregate decides, itself included and each policy counted as often
/// as it is reached through nested aggregates.
pub const AGGREGATE_SIZE_LIMIT: usize = 1024;

/// Whether a policy's decision stands or is inverted.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Logic {
    #[default]
    Positive,
    Negative,
}

/// How the decisions of several policies combine into one. Without any decision, every
/// strategy denies.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionStrategy {
    /// Every decision permits.
    #[default]
    Unanimous,
    /// At least one decision permits.
    Affirmative,
    /// More decisions permit than deny.
    Consensus,
}

/// Whether a role of a role rule must be held, or is one of those of which one suffices.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleRequirement {
    Required,
    #[default]
    Optional,
}

/// Whether a client scope of a client scope rule must be granted, or is one of those of which
/// one suffices.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeRequirement {
    Required,
    #[default]
    Optional,
}

/// A claim of who asks and the pattern its value has to match as a whole.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimMatch {
    pub claim: ClaimPath,
    pub pattern: NamePattern,
}

/// Whether members of a group's subgroups count as its members for a group rule.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupReach {
    #[default]
    Group,
    /// The group and every group below it.
    Subtree,
}

/// Inclusive bounds of a recurring part of the time (a month, an hour), first not after last.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Interval<T> {
    pub first: T,
    pub last: T,
}

impl<T: PartialOrd> Interval<T> {
    pub fn contains(&self, value: &T) -> bool {
        self.first <= *value && *value <= self.last
    }
}

/// When a time rule permits, in UTC: every bound that is set must hold.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TimeWindow {
    pub not_before: Option<Timestamp>,
    pub not_on_or_after: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub years: Option<Interval<i32>>,
    /// 1 to 12.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub months: Option<Interval<u32>>,
    /// 1 to 31.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days_of_month: Option<Interval<u32>>,
    /// 0 to 23.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hours: Option<Interval<u32>>,
    /// 0 to 59.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minutes: Option<Interval<u32>>,
}

/// What a policy asks of who asks.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyRule {
    /// The asking user is one of these.
    Users(BTreeSet<UserId>),
    /// The asking client is one of these.
    Clients(BTreeSet<ClientId>),
    /// Every required role is held, and at least one of the roles; held means effective
    /// (through groups and composites).
    Roles(BTreeMap<RoleId, RoleRequirement>),
    /// The asking user belongs to one of these groups.
    Groups(BTreeMap<GroupId, GroupReach>),
    /// The request falls in the window.
    Time(TimeWindow),
    /// Every required client scope was granted to the request, and at least one of the scopes.
    ClientScopes(BTreeMap<ClientScopeId, ScopeRequirement>),
    /// The asking user is a member of one of these organizations.
    Organizations(BTreeSet<OrganizationId>),
    /// A claim of the request's token matches.
    Claim(ClaimMatch),
    /// Other policies of the realm, combined.
    Aggregate {
        policies: BTreeSet<PolicyId>,
        strategy: DecisionStrategy,
    },
}

/// What a policy belongs to, and which permissions may use it.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PolicyOwner {
    /// The realm, for its admin permissions.
    #[default]
    Realm,
    /// A client acting as resource server, for its permissions.
    ResourceServer(ClientId),
}

/// A named policy of a realm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub id: PolicyId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    #[serde(default)]
    pub owner: PolicyOwner,
    pub name: PolicyName,
    pub description: Option<String>,
    pub logic: Logic,
    pub rule: PolicyRule,
}

impl Policy {
    #[must_use]
    pub fn new(id: PolicyId, realm: RealmContext, name: PolicyName, rule: PolicyRule) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            owner: PolicyOwner::Realm,
            name,
            description: None,
            logic: Logic::Positive,
            rule,
        }
    }

    #[must_use]
    pub fn with_owner(self, owner: PolicyOwner) -> Self {
        Self { owner, ..self }
    }

    #[must_use]
    pub fn with_logic(self, logic: Logic) -> Self {
        Self { logic, ..self }
    }

    #[must_use]
    pub fn with_description(self, description: impl Into<String>) -> Self {
        Self {
            description: Some(description.into()),
            ..self
        }
    }
}

impl_realm_scoped!(Policy => Policy);

/// Which entities of a type a permission is about.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "openapi", schemars(rename = "Targets{I}"))]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Targets<I: Ord> {
    /// Every entity of the type, present and future.
    All,
    /// These entities; ids of entities deleted since are ignored.
    Only(BTreeSet<I>),
}

impl<I: Ord> Targets<I> {
    pub fn covers(&self, id: &I) -> bool {
        match self {
            Self::All => true,
            Self::Only(ids) => ids.contains(id),
        }
    }

    /// The entities the targets name, if they name any.
    pub fn named(&self) -> Option<&BTreeSet<I>> {
        match self {
            Self::All => None,
            Self::Only(ids) => Some(ids),
        }
    }
}

/// Which groups a permission is about. Access to members reaches the members of subgroups
/// either way; access to the groups themselves reaches subgroups only through
/// [`GroupTargets::Subtrees`].
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupTargets {
    /// Every group, present and future.
    All,
    /// These groups; ids of groups deleted since are ignored.
    Only(BTreeSet<GroupId>),
    /// These groups and every group below them, present and future.
    Subtrees(BTreeSet<GroupId>),
}

impl GroupTargets {
    /// The groups the targets name, if they name any.
    pub fn named(&self) -> Option<&BTreeSet<GroupId>> {
        match self {
            Self::All => None,
            Self::Only(groups) | Self::Subtrees(groups) => Some(groups),
        }
    }
}

/// What a permission allows on users.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserAccess {
    View,
    Manage,
    Impersonate,
    /// Acting for the user through token exchange, once the user consented to it.
    Delegate,
    MapRoles,
    ManageGroupMembership,
    ResetPassword,
}

/// What a permission allows on groups, and through them on their members (those of subgroups
/// included).
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupAccess {
    View,
    Manage,
    /// Adding users to the group and removing them.
    ManageMembership,
    /// [`UserAccess::View`] on the members.
    ViewMembers,
    /// [`UserAccess::Manage`] on the members.
    ManageMembers,
    /// [`UserAccess::Impersonate`] on the members.
    ImpersonateMembers,
    /// [`UserAccess::Delegate`] on the members.
    DelegateMembers,
    /// [`UserAccess::ManageGroupMembership`] on the members.
    ManageMembershipOfMembers,
}

impl GroupAccess {
    /// What the access allows on the group's members, if anything.
    pub const fn on_members(self) -> Option<UserAccess> {
        match self {
            Self::ViewMembers => Some(UserAccess::View),
            Self::ManageMembers => Some(UserAccess::Manage),
            Self::ImpersonateMembers => Some(UserAccess::Impersonate),
            Self::DelegateMembers => Some(UserAccess::Delegate),
            Self::ManageMembershipOfMembers => Some(UserAccess::ManageGroupMembership),
            Self::View | Self::Manage | Self::ManageMembership => None,
        }
    }
}

/// What a permission allows on clients.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAccess {
    View,
    Manage,
    /// Mapping the client's roles to users and groups.
    MapRoles,
    /// Mapping the client's roles to client scopes and clients.
    MapRolesClientScope,
    /// Making the client's roles composites of other roles.
    MapRolesComposite,
}

/// What a permission allows on roles.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleAccess {
    /// Mapping the role to users and groups.
    MapRole,
    /// Mapping the role to client scopes and clients.
    MapRoleClientScope,
    /// Making the role a composite of other roles.
    MapRoleComposite,
}

/// What a permission allows on organizations.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrganizationAccess {
    View,
    Manage,
}

/// The entities of one type a permission is about and what it allows on them; an access of
/// another type cannot be expressed.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Grant {
    Users {
        targets: Targets<UserId>,
        access: BTreeSet<UserAccess>,
    },
    Groups {
        targets: GroupTargets,
        access: BTreeSet<GroupAccess>,
    },
    Clients {
        targets: Targets<ClientId>,
        access: BTreeSet<ClientAccess>,
    },
    Roles {
        targets: Targets<RoleId>,
        access: BTreeSet<RoleAccess>,
    },
    Organizations {
        targets: Targets<OrganizationId>,
        access: BTreeSet<OrganizationAccess>,
    },
}

/// Whether a permission grants its access or refuses it.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    #[default]
    Permit,
    Deny,
}

/// A fine-grained admin permission: its grant takes effect for the admins its policies, combined
/// by its strategy, permit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminPermission {
    pub id: AdminPermissionId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub name: PermissionName,
    pub description: Option<String>,
    pub grant: Grant,
    pub effect: Effect,
    pub policies: BTreeSet<PolicyId>,
    pub strategy: DecisionStrategy,
}

impl AdminPermission {
    #[must_use]
    pub fn new(
        id: AdminPermissionId,
        realm: RealmContext,
        name: PermissionName,
        grant: Grant,
        policies: impl IntoIterator<Item = PolicyId>,
    ) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            name,
            description: None,
            grant,
            effect: Effect::Permit,
            policies: policies.into_iter().collect(),
            strategy: DecisionStrategy::Unanimous,
        }
    }

    #[must_use]
    pub fn with_effect(self, effect: Effect) -> Self {
        Self { effect, ..self }
    }

    #[must_use]
    pub fn with_strategy(self, strategy: DecisionStrategy) -> Self {
        Self { strategy, ..self }
    }
}

impl_realm_scoped!(AdminPermission => AdminPermission);
