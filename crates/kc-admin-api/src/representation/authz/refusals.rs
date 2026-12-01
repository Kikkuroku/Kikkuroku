use kc_authz::{CompileError, CompileErrorKind};
use kc_model::authz::{
    AGGREGATE_DEPTH_LIMIT, AGGREGATE_SIZE_LIMIT, Interval, PolicyOwner, PolicyRule, TimeWindow,
};
use kc_model::validation::Refusals;
use kc_model::{EntityKind, FieldPath, Invalid, Range, Refused, Rule};

use crate::violation::Refusal;
use crate::vocabulary::authz::{
    AGGREGATE, CLAIM, CLIENT_SCOPES, CLIENTS, DAYS_OF_MONTH, GROUPS, HOURS, MINUTES, MONTHS,
    ORGANIZATIONS, POLICIES, ROLES, RULE, TIME, USERS, YEARS,
};
use crate::vocabulary::limit;

/// Where in a policy the members of an aggregate are.
pub fn aggregate_members() -> FieldPath {
    FieldPath::member(RULE).at(AGGREGATE).at(POLICIES)
}

/// Why policies do not compile, refused at the field `at`.
pub fn compile_refusal(at: FieldPath, error: &CompileError) -> Refused {
    match error.kind() {
        CompileErrorKind::Cycle => Refused::new(at, Refusal::PolicyCycle),
        CompileErrorKind::Unknown => Refused::new(
            at,
            Invalid::Unknown {
                kind: EntityKind::Policy,
            },
        ),
        CompileErrorKind::TooDeep => Refused::new(
            at,
            Refusal::PolicyTooDeep {
                max: AGGREGATE_DEPTH_LIMIT,
            },
        ),
        CompileErrorKind::TooLarge => Refused::new(
            at,
            Refusal::PolicyTooLarge {
                max: AGGREGATE_SIZE_LIMIT,
            },
        ),
    }
}

pub(super) fn rule_refusals(rule: &PolicyRule) -> Refusals {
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
pub(super) fn owner_refusal(owner: PolicyOwner, rule: &PolicyRule) -> Option<Refused> {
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
