use std::collections::{BTreeMap, BTreeSet};

use kc_model::authz::{
    ClaimMatch, ClientAccess, DecisionStrategy, Effect, GroupAccess, GroupReach, Logic,
    OrganizationAccess, RoleAccess, Targets, TimeWindow, UserAccess,
};
use kc_model::{Alias, ClientIdentifier, PermissionName, PolicyName, ScopeName, Username};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::roles::{RoleRef, RoleRefs};

/// An authorization policy; its rule names what it is about by natural key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyDocument {
    pub name: PolicyName,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub logic: Logic,
    pub rule: RuleDocument,
}

/// What a policy decides on, by natural key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RuleDocument {
    /// The asking user is one of these.
    Users(BTreeSet<Username>),
    /// The asking client is one of these.
    Clients(BTreeSet<ClientIdentifier>),
    /// Every required role is held, and at least one of all of them.
    Roles {
        #[serde(default, skip_serializing_if = "RoleRefs::is_empty")]
        required: RoleRefs,
        #[serde(default, skip_serializing_if = "RoleRefs::is_empty")]
        optional: RoleRefs,
    },
    /// The asking user belongs to one of these groups, by path.
    Groups(BTreeMap<String, GroupReach>),
    /// Every required client scope was granted to the request, and at least one of all of them.
    ClientScopes {
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        required: BTreeSet<ScopeName>,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        optional: BTreeSet<ScopeName>,
    },
    /// The asking user is a member of one of these organizations, by alias.
    Organizations(BTreeSet<Alias>),
    /// A claim of the request's token matches.
    Claim(ClaimMatch),
    Time(TimeWindow),
    /// Other policies of the document or the realm, by name, combined.
    Aggregate {
        policies: BTreeSet<PolicyName>,
        #[serde(default)]
        strategy: DecisionStrategy,
    },
}

/// A fine-grained admin permission; its grant and policies by natural key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PermissionDocument {
    pub name: PermissionName,
    #[serde(default)]
    pub description: Option<String>,
    pub grant: GrantDocument,
    #[serde(default)]
    pub effect: Effect,
    pub policies: BTreeSet<PolicyName>,
    #[serde(default)]
    pub strategy: DecisionStrategy,
}

/// The entities of one type a permission is about, by natural key, and what it allows on them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum GrantDocument {
    Users {
        targets: Targets<Username>,
        access: BTreeSet<UserAccess>,
    },
    /// Groups by path.
    Groups {
        targets: GroupTargetsDocument,
        access: BTreeSet<GroupAccess>,
    },
    Clients {
        targets: Targets<ClientIdentifier>,
        access: BTreeSet<ClientAccess>,
    },
    Roles {
        targets: Targets<RoleRef>,
        access: BTreeSet<RoleAccess>,
    },
    /// Organizations by alias.
    Organizations {
        targets: Targets<Alias>,
        access: BTreeSet<OrganizationAccess>,
    },
}

/// Groups by path: every group, these groups, or these groups and everything below them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GroupTargetsDocument {
    All,
    Only(BTreeSet<String>),
    Subtrees(BTreeSet<String>),
}
