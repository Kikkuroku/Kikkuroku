use std::collections::BTreeSet;

use kc_core::Reference;
use kc_model::authz::{
    AdminPermission, DecisionStrategy, Effect, Grant, Interval, Logic, Policy, PolicyOwner,
    PolicyRule, TimeWindow,
};
use kc_model::validation::{Refusals, Validated, validated};
use kc_model::{
    AdminPermissionId, FieldPath, Invalid, PermissionName, PolicyId, PolicyName, Range, Refused,
    Rule,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::violation::Refusal;
use crate::vocabulary::authz::{
    ACCESS, AGGREGATE, CLAIM, CLIENT_SCOPES, CLIENTS, DAYS_OF_MONTH, GRANT, GROUPS, HOURS, MINUTES,
    MONTHS, ORGANIZATIONS, POLICIES, ROLES, RULE, TARGETS, TIME, USERS, YEARS,
};
use crate::vocabulary::limit;

/// An authorization policy of the realm: who it permits, by one rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyRepresentation {
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<PolicyId>,
    pub name: PolicyName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub logic: Logic,
    pub rule: PolicyRule,
}

impl From<&Policy> for PolicyRepresentation {
    fn from(policy: &Policy) -> Self {
        Self {
            id: Some(policy.id),
            name: policy.name.clone(),
            description: policy.description.clone(),
            logic: policy.logic,
            rule: policy.rule.clone(),
        }
    }
}

impl PolicyRepresentation {
    /// `base` with this representation applied: the rule names someone, the bounds of a time
    /// window are in order and in range, and a policy of the realm has no rule about the
    /// request's token. Whether what it names exists is left to the caller
    /// ([`Self::references`]).
    pub fn apply(self, base: &Policy) -> Validated<Policy> {
        let refusals: Refusals = rule_refusals(&self.rule)
            .into_iter()
            .chain(owner_refusal(base.owner, &self.rule))
            .collect();
        validated(
            Policy {
                name: self.name,
                description: self.description,
                logic: self.logic,
                rule: self.rule,
                ..base.clone()
            },
            refusals,
        )
    }

    /// The entities the rule names, at their members; an aggregate names policies of `owner`.
    pub fn references(&self, owner: PolicyOwner) -> Vec<(FieldPath, Reference)> {
        let at = |kind: &str| FieldPath::member(RULE).at(kind);
        let named =
            |kind: &str, references: Vec<(String, Reference)>| -> Vec<(FieldPath, Reference)> {
                references
                    .into_iter()
                    .map(|(id, reference)| (at(kind).at(id), reference))
                    .collect()
            };
        match &self.rule {
            PolicyRule::Users(users) => named(
                USERS,
                users
                    .iter()
                    .map(|id| (id.to_string(), Reference::User(*id)))
                    .collect(),
            ),
            PolicyRule::Clients(clients) => named(
                CLIENTS,
                clients
                    .iter()
                    .map(|id| (id.to_string(), Reference::Client(*id)))
                    .collect(),
            ),
            PolicyRule::Roles(roles) => named(
                ROLES,
                roles
                    .keys()
                    .map(|id| (id.to_string(), Reference::Role(*id)))
                    .collect(),
            ),
            PolicyRule::Groups(groups) => named(
                GROUPS,
                groups
                    .keys()
                    .map(|id| (id.to_string(), Reference::Group(*id)))
                    .collect(),
            ),
            PolicyRule::Aggregate { policies, .. } => policies
                .iter()
                .map(|id| {
                    (
                        at(AGGREGATE).at(POLICIES).at(id.to_string()),
                        Reference::Policy(owner, *id),
                    )
                })
                .collect(),
            PolicyRule::ClientScopes(scopes) => named(
                CLIENT_SCOPES,
                scopes
                    .keys()
                    .map(|id| (id.to_string(), Reference::ClientScope(*id)))
                    .collect(),
            ),
            PolicyRule::Organizations(organizations) => named(
                ORGANIZATIONS,
                organizations
                    .iter()
                    .map(|id| (id.to_string(), Reference::Organization(*id)))
                    .collect(),
            ),
            PolicyRule::Time(_) | PolicyRule::Claim(_) => Vec::new(),
        }
    }
}

/// Where in a policy the members of an aggregate are.
pub fn aggregate_members() -> FieldPath {
    FieldPath::member(RULE).at(AGGREGATE).at(POLICIES)
}

fn rule_refusals(rule: &PolicyRule) -> Refusals {
    let required = |kind: &str, empty: bool| {
        empty.then(|| Refused::new(FieldPath::member(RULE).at(kind), Invalid::Required))
    };
    match rule {
        PolicyRule::Users(users) => required(USERS, users.is_empty()).into_iter().collect(),
        PolicyRule::Clients(clients) => required(CLIENTS, clients.is_empty()).into_iter().collect(),
        PolicyRule::Roles(roles) => required(ROLES, roles.is_empty()).into_iter().collect(),
        PolicyRule::Groups(groups) => required(GROUPS, groups.is_empty()).into_iter().collect(),
        PolicyRule::Aggregate { policies, .. } => policies
            .is_empty()
            .then(|| Refused::new(aggregate_members(), Invalid::Required))
            .into_iter()
            .collect(),
        PolicyRule::ClientScopes(scopes) => required(CLIENT_SCOPES, scopes.is_empty())
            .into_iter()
            .collect(),
        PolicyRule::Organizations(organizations) => {
            required(ORGANIZATIONS, organizations.is_empty())
                .into_iter()
                .collect()
        }
        PolicyRule::Claim(_) => Vec::new(),
        PolicyRule::Time(window) => window_refusals(window),
    }
}

/// The realm's policies decide admin permissions on stored facts; rules about the request's
/// token are refused there.
fn owner_refusal(owner: PolicyOwner, rule: &PolicyRule) -> Option<Refused> {
    let token_rule = match rule {
        PolicyRule::ClientScopes(_) => Some(CLIENT_SCOPES),
        PolicyRule::Claim(_) => Some(CLAIM),
        _ => None,
    };
    match owner {
        PolicyOwner::Realm => token_rule
            .map(|kind| Refused::new(FieldPath::member(RULE).at(kind), Invalid::Unsupported)),
        PolicyOwner::ResourceServer(_) => None,
    }
}

fn window_refusals(window: &TimeWindow) -> Refusals {
    let parts = [
        (MONTHS, window.months, limit::MONTHS),
        (DAYS_OF_MONTH, window.days_of_month, limit::DAYS_OF_MONTH),
        (HOURS, window.hours, limit::HOURS),
        (MINUTES, window.minutes, limit::MINUTES),
    ];
    reversed(YEARS, window.years)
        .into_iter()
        .chain(parts.iter().filter_map(|(part, interval, range)| {
            reversed(part, *interval).or_else(|| out_of_range(part, *interval, *range))
        }))
        .collect()
}

fn time_part(part: &str) -> FieldPath {
    FieldPath::member(RULE).at(TIME).at(part)
}

/// A refusal of the interval `part` when its first value comes after its last.
fn reversed<T: PartialOrd>(part: &str, interval: Option<Interval<T>>) -> Option<Refused> {
    interval
        .filter(|interval| interval.first > interval.last)
        .map(|_| Refused::new(time_part(part), Refusal::ReversedInterval))
}

/// A refusal of the interval `part` when a bound lies outside `range`.
fn out_of_range(part: &str, interval: Option<Interval<u32>>, range: Range<u32>) -> Option<Refused> {
    interval
        .filter(|interval| !range.keeps(&interval.first) || !range.keeps(&interval.last))
        .map(|_| {
            Refused::new(
                time_part(part),
                Invalid::OutOfRange {
                    min: range.min().map_or(u64::MIN, u64::from),
                    max: range.max().map_or(u64::MAX, u64::from),
                },
            )
        })
}

/// A fine-grained admin permission: what it grants or refuses on which entities, to the admins
/// its policies permit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdminPermissionRepresentation {
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<AdminPermissionId>,
    pub name: PermissionName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub grant: Grant,
    #[serde(default)]
    pub effect: Effect,
    /// The policies selecting the admins the permission applies to.
    pub policies: BTreeSet<PolicyId>,
    #[serde(default)]
    pub strategy: DecisionStrategy,
}

impl From<&AdminPermission> for AdminPermissionRepresentation {
    fn from(permission: &AdminPermission) -> Self {
        Self {
            id: Some(permission.id),
            name: permission.name.clone(),
            description: permission.description.clone(),
            grant: permission.grant.clone(),
            effect: permission.effect,
            policies: permission.policies.clone(),
            strategy: permission.strategy,
        }
    }
}

/// The member of a grant's type, its targets' ids as references, and whether it allows
/// anything and names any entity.
fn grant_parts(grant: &Grant) -> (&'static str, Vec<(String, Reference)>, bool, bool) {
    fn named<I: Ord + ToString + Copy>(
        ids: Option<&BTreeSet<I>>,
        reference: fn(I) -> Reference,
    ) -> (Vec<(String, Reference)>, bool) {
        ids.map_or((Vec::new(), false), |ids| {
            (
                ids.iter()
                    .map(|id| (id.to_string(), reference(*id)))
                    .collect(),
                ids.is_empty(),
            )
        })
    }
    match grant {
        Grant::Users { targets, access } => {
            let (ids, empty) = named(targets.named(), Reference::User);
            (USERS, ids, access.is_empty(), empty)
        }
        Grant::Groups { targets, access } => {
            let (ids, empty) = named(targets.named(), Reference::Group);
            (GROUPS, ids, access.is_empty(), empty)
        }
        Grant::Clients { targets, access } => {
            let (ids, empty) = named(targets.named(), Reference::Client);
            (CLIENTS, ids, access.is_empty(), empty)
        }
        Grant::Roles { targets, access } => {
            let (ids, empty) = named(targets.named(), Reference::Role);
            (ROLES, ids, access.is_empty(), empty)
        }
        Grant::Organizations { targets, access } => {
            let (ids, empty) = named(targets.named(), Reference::Organization);
            (ORGANIZATIONS, ids, access.is_empty(), empty)
        }
    }
}

impl AdminPermissionRepresentation {
    /// `base` with this representation applied: the grant allows something on some entity, and
    /// some policy selects admins. Whether what it names exists is left to the caller
    /// ([`Self::references`]).
    pub fn apply(self, base: &AdminPermission) -> Validated<AdminPermission> {
        let (kind, _, no_access, no_targets) = grant_parts(&self.grant);
        let at = |member: &str| FieldPath::member(GRANT).at(kind).at(member);
        let refusals: Refusals = no_access
            .then(|| Refused::new(at(ACCESS), Invalid::Required))
            .into_iter()
            .chain(no_targets.then(|| Refused::new(at(TARGETS), Invalid::Required)))
            .chain(
                self.policies
                    .is_empty()
                    .then(|| Refused::new(POLICIES, Invalid::Required)),
            )
            .collect();
        validated(
            AdminPermission {
                name: self.name,
                description: self.description,
                grant: self.grant,
                effect: self.effect,
                policies: self.policies,
                strategy: self.strategy,
                ..base.clone()
            },
            refusals,
        )
    }

    /// The policies and the entities the permission names, at their members.
    pub fn references(&self) -> Vec<(FieldPath, Reference)> {
        let (kind, targets, _, _) = grant_parts(&self.grant);
        self.policies
            .iter()
            .map(|id| {
                (
                    FieldPath::member(POLICIES).at(id.to_string()),
                    Reference::Policy(PolicyOwner::Realm, *id),
                )
            })
            .chain(targets.into_iter().map(|(id, reference)| {
                (
                    FieldPath::member(GRANT).at(kind).at(TARGETS).at(id),
                    reference,
                )
            }))
            .collect()
    }
}
