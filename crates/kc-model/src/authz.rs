//! Authorization policies: rules about who asks, decided by `kc-authz` and combined by
//! decision strategies. Admin permissions use them now, resource servers later.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{ClientId, GroupId, PolicyId, RealmId, RoleId, TenantId, UserId};
use crate::names::PolicyName;

/// Whether a policy's decision stands or is inverted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Logic {
    #[default]
    Positive,
    Negative,
}

/// How the decisions of several policies combine into one. Without any decision, every
/// strategy denies.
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
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleRequirement {
    Required,
    #[default]
    Optional,
}

/// Whether members of a group's subgroups count as its members for a group rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupReach {
    #[default]
    Group,
    /// The group and every group below it.
    Subtree,
}

/// Inclusive bounds of a recurring part of the time (a month, an hour), first not after last.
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
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TimeWindow {
    pub not_before: Option<Timestamp>,
    pub not_on_or_after: Option<Timestamp>,
    pub years: Option<Interval<i32>>,
    /// 1 to 12.
    pub months: Option<Interval<u32>>,
    /// 1 to 31.
    pub days_of_month: Option<Interval<u32>>,
    /// 0 to 23.
    pub hours: Option<Interval<u32>>,
    /// 0 to 59.
    pub minutes: Option<Interval<u32>>,
}

/// What a policy asks of who asks.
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
    /// Other policies of the realm, combined.
    Aggregate {
        policies: BTreeSet<PolicyId>,
        strategy: DecisionStrategy,
    },
}

/// A named policy of a realm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub id: PolicyId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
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
            name,
            description: None,
            logic: Logic::Positive,
            rule,
        }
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
