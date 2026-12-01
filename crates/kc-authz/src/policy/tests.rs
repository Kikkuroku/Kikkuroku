use std::collections::{BTreeMap, BTreeSet};

use chrono::{TimeZone, Utc};
use kc_model::authz::{
    AGGREGATE_DEPTH_LIMIT, AGGREGATE_SIZE_LIMIT, ClaimMatch, GroupReach, Interval, Logic,
    PolicyRule, RoleRequirement, ScopeRequirement, TimeWindow,
};
use kc_model::{
    ClientId, ClientScopeId, GroupId, NamePattern, OrganizationId, PolicyId, PolicyName,
    RealmContext, RealmId, RoleId, TenantContext, TenantId, Timestamp, UserId,
};

use super::*;

const NAME: &str = "policy";
/// How many aggregates a layer of nested aggregates has, each containing the layer below.
const WIDTH: usize = 6;

fn realm() -> RealmContext {
    TenantContext::new(TenantId::generate()).realm(RealmId::generate())
}

fn noon() -> Timestamp {
    Utc.with_ymd_and_hms(2026, 6, 15, 12, 30, 0)
        .single()
        .unwrap()
}

fn definition(realm: RealmContext, rule: PolicyRule) -> kc_model::authz::Policy {
    kc_model::authz::Policy::new(
        PolicyId::generate(),
        realm,
        NAME.parse::<PolicyName>().unwrap(),
        rule,
    )
}

/// Whether the single policy of `rule` permits `identity`.
fn permits(rule: PolicyRule, identity: &Identity) -> bool {
    let policy = definition(realm(), rule);
    let policies = Policies::compile(std::slice::from_ref(&policy)).unwrap();
    policies.get(policy.id).unwrap().decide(identity).permits()
}

#[test]
fn users_and_clients_are_matched_by_id() {
    let (user, client) = (UserId::generate(), ClientId::generate());
    let asking = Identity::new(noon()).with_user(user).with_client(client);
    assert!(permits(PolicyRule::Users(BTreeSet::from([user])), &asking));
    assert!(!permits(
        PolicyRule::Users(BTreeSet::from([UserId::generate()])),
        &asking
    ));
    assert!(permits(
        PolicyRule::Clients(BTreeSet::from([client])),
        &asking
    ));
    assert!(!permits(PolicyRule::Users(BTreeSet::new()), &asking));
    assert!(!permits(
        PolicyRule::Clients(BTreeSet::from([client])),
        &Identity::new(noon())
    ));
}

#[test]
fn required_roles_must_all_be_held_and_one_role_at_least() {
    let (admin, auditor, other) = (RoleId::generate(), RoleId::generate(), RoleId::generate());
    let rule =
        |roles: &[(RoleId, RoleRequirement)]| PolicyRule::Roles(roles.iter().copied().collect());
    let holding = Identity::new(noon()).with_roles([admin, auditor]);
    assert!(permits(
        rule(&[
            (admin, RoleRequirement::Required),
            (other, RoleRequirement::Optional)
        ]),
        &holding
    ));
    assert!(!permits(
        rule(&[
            (admin, RoleRequirement::Required),
            (other, RoleRequirement::Required)
        ]),
        &holding
    ));
    assert!(permits(
        rule(&[
            (other, RoleRequirement::Optional),
            (auditor, RoleRequirement::Optional)
        ]),
        &holding
    ));
    assert!(!permits(
        rule(&[(other, RoleRequirement::Optional)]),
        &holding
    ));
    assert!(!permits(rule(&[]), &holding));
}

#[test]
fn groups_reach_their_subtree_only_when_asked_to() {
    let (parent, child) = (GroupId::generate(), GroupId::generate());
    let member = Identity::new(noon()).with_groups([child], [parent]);
    let rule = |reach| PolicyRule::Groups(BTreeMap::from([(parent, reach)]));
    assert!(!permits(rule(GroupReach::Group), &member));
    assert!(permits(rule(GroupReach::Subtree), &member));
    assert!(permits(
        PolicyRule::Groups(BTreeMap::from([(child, GroupReach::Group)])),
        &member
    ));
}

#[test]
fn time_windows_bound_every_part_that_is_set() {
    let asking = Identity::new(noon());
    let window = |window: TimeWindow| PolicyRule::Time(window);
    assert!(permits(window(TimeWindow::default()), &asking));
    assert!(permits(
        window(TimeWindow {
            not_before: Some(noon()),
            hours: Some(Interval { first: 9, last: 17 }),
            months: Some(Interval { first: 6, last: 6 }),
            ..TimeWindow::default()
        }),
        &asking
    ));
    assert!(!permits(
        window(TimeWindow {
            not_on_or_after: Some(noon()),
            ..TimeWindow::default()
        }),
        &asking
    ));
    assert!(!permits(
        window(TimeWindow {
            minutes: Some(Interval { first: 0, last: 15 }),
            ..TimeWindow::default()
        }),
        &asking
    ));
}

#[test]
fn aggregates_combine_their_members_under_logic() {
    let realm = realm();
    let user = UserId::generate();
    let asking = Identity::new(noon()).with_user(user);
    let allow = definition(realm, PolicyRule::Users(BTreeSet::from([user])));
    let deny = definition(realm, PolicyRule::Users(BTreeSet::new()));
    let aggregate = |strategy| {
        definition(
            realm,
            PolicyRule::Aggregate {
                policies: BTreeSet::from([allow.id, deny.id]),
                strategy,
            },
        )
    };
    let unanimous = aggregate(DecisionStrategy::Unanimous);
    let affirmative = aggregate(DecisionStrategy::Affirmative);
    let negated = aggregate(DecisionStrategy::Unanimous).with_logic(Logic::Negative);
    let policies = Policies::compile(&[
        allow.clone(),
        deny.clone(),
        unanimous.clone(),
        affirmative.clone(),
        negated.clone(),
    ])
    .unwrap();
    let decide = |id| policies.get(id).unwrap().decide(&asking);
    assert_eq!(decide(unanimous.id), Decision::Deny);
    assert_eq!(decide(affirmative.id), Decision::Permit);
    assert_eq!(decide(negated.id), Decision::Permit);
    assert_eq!(
        policies.decide(
            &[allow.id, PolicyId::generate()],
            DecisionStrategy::Unanimous,
            &asking
        ),
        Decision::Deny,
        "unknown policies deny"
    );
    assert_eq!(
        policies.decide(&[allow.id], DecisionStrategy::Unanimous, &asking),
        Decision::Permit
    );
}

#[test]
fn aggregates_of_unknown_policies_or_of_themselves_do_not_compile() {
    let realm = realm();
    let missing = PolicyId::generate();
    let dangling = definition(
        realm,
        PolicyRule::Aggregate {
            policies: BTreeSet::from([missing]),
            strategy: DecisionStrategy::Affirmative,
        },
    );
    let error = Policies::compile(&[dangling]).unwrap_err();
    assert_eq!(error.kind(), CompileErrorKind::Unknown);
    assert_eq!(error.policy(), missing);

    let (first, second) = (PolicyId::generate(), PolicyId::generate());
    let pointing = |id, at| kc_model::authz::Policy {
        id,
        ..definition(
            realm,
            PolicyRule::Aggregate {
                policies: BTreeSet::from([at]),
                strategy: DecisionStrategy::Unanimous,
            },
        )
    };
    let error = Policies::compile(&[pointing(first, second), pointing(second, first)]).unwrap_err();
    assert_eq!(error.kind(), CompileErrorKind::Cycle);
    let error = Policies::compile(&[pointing(first, first)]).unwrap_err();
    assert_eq!(error.kind(), CompileErrorKind::Cycle);
}

#[test]
fn required_client_scopes_must_all_be_granted_and_one_scope_at_least() {
    let (orders, invoices, other) = (
        ClientScopeId::generate(),
        ClientScopeId::generate(),
        ClientScopeId::generate(),
    );
    let rule = |scopes: &[(ClientScopeId, ScopeRequirement)]| {
        PolicyRule::ClientScopes(scopes.iter().copied().collect())
    };
    let granted = Identity::new(noon()).with_scopes([orders, invoices]);
    assert!(permits(
        rule(&[
            (orders, ScopeRequirement::Required),
            (other, ScopeRequirement::Optional)
        ]),
        &granted
    ));
    assert!(!permits(
        rule(&[
            (orders, ScopeRequirement::Required),
            (other, ScopeRequirement::Required)
        ]),
        &granted
    ));
    assert!(!permits(
        rule(&[(other, ScopeRequirement::Optional)]),
        &granted
    ));
}

#[test]
fn organization_members_are_permitted() {
    let (acme, globex) = (OrganizationId::generate(), OrganizationId::generate());
    let member = Identity::new(noon()).with_organizations([acme]);
    assert!(permits(
        PolicyRule::Organizations(BTreeSet::from([acme, globex])),
        &member
    ));
    assert!(!permits(
        PolicyRule::Organizations(BTreeSet::from([globex])),
        &member
    ));
}

#[test]
fn claims_match_the_whole_pattern() {
    let claims = serde_json::json!({
        "department": "sales-emea",
        "level": 3,
        "verified": true,
        "groups": ["staff", ["nested"]],
        "address": {"country": "PL"},
    });
    let asking = Identity::new(noon()).with_claims(claims.as_object().cloned().unwrap());
    let rule = |claim: &str, pattern: &str| {
        PolicyRule::Claim(ClaimMatch {
            claim: claim.parse().unwrap(),
            pattern: NamePattern::parse(pattern).unwrap(),
        })
    };
    assert!(permits(rule("department", "sales-.*"), &asking));
    assert!(
        !permits(rule("department", "sales"), &asking),
        "whole value"
    );
    assert!(permits(rule("level", "[3-5]"), &asking));
    assert!(permits(rule("verified", "true"), &asking));
    assert!(permits(rule("groups", "staff"), &asking));
    assert!(!permits(rule("groups", "nested"), &asking));
    assert!(permits(rule("address.country", "PL"), &asking));
    assert!(!permits(rule("address", ".*"), &asking));
    assert!(!permits(rule("missing", ".*"), &asking));
}

fn aggregate_of(
    realm: RealmContext,
    members: impl IntoIterator<Item = PolicyId>,
) -> kc_model::authz::Policy {
    definition(
        realm,
        PolicyRule::Aggregate {
            policies: members.into_iter().collect(),
            strategy: DecisionStrategy::Unanimous,
        },
    )
}

/// A leaf permitting `user` under `depth` aggregates, each containing the one before.
fn chain(realm: RealmContext, user: UserId, depth: usize) -> Vec<kc_model::authz::Policy> {
    let leaf = definition(realm, PolicyRule::Users(BTreeSet::from([user])));
    let mut chain = vec![leaf];
    for _ in 0..depth {
        let outer = aggregate_of(realm, chain.last().map(|inner| inner.id));
        chain.push(outer);
    }
    chain
}

#[test]
fn aggregates_nest_up_to_the_depth_limit_in_any_order() {
    let (realm, user) = (realm(), UserId::generate());
    let asking = Identity::new(noon()).with_user(user);
    let reversed = |chain: Vec<kc_model::authz::Policy>| chain.into_iter().rev().collect();

    let allowed = chain(realm, user, AGGREGATE_DEPTH_LIMIT);
    let outermost = allowed.last().unwrap().id;
    for definitions in [allowed.clone(), reversed(allowed)] {
        let policies = Policies::compile(&definitions).unwrap();
        assert!(policies.get(outermost).unwrap().decide(&asking).permits());
    }

    let deeper = chain(realm, user, AGGREGATE_DEPTH_LIMIT + 1);
    for definitions in [deeper.clone(), reversed(deeper)] {
        let error = Policies::compile(&definitions).unwrap_err();
        assert_eq!(error.kind(), CompileErrorKind::TooDeep);
    }
}

#[test]
fn a_chain_far_deeper_than_the_limit_is_refused_without_descending() {
    let deep: Vec<_> = chain(realm(), UserId::generate(), 100_000)
        .into_iter()
        .rev()
        .collect();
    let error = Policies::compile(&deep).unwrap_err();
    assert_eq!(error.kind(), CompileErrorKind::TooDeep);
}

#[test]
fn aggregates_decide_no_more_policies_than_the_size_limit() {
    let realm = realm();
    let leaves = |count: usize| -> Vec<kc_model::authz::Policy> {
        (0..count)
            .map(|_| definition(realm, PolicyRule::Users(BTreeSet::new())))
            .collect()
    };
    let over = |members: Vec<kc_model::authz::Policy>| {
        let aggregate = aggregate_of(realm, members.iter().map(|member| member.id));
        Policies::compile(&[members, vec![aggregate]].concat())
    };
    assert!(over(leaves(AGGREGATE_SIZE_LIMIT - 1)).is_ok());
    assert_eq!(
        over(leaves(AGGREGATE_SIZE_LIMIT)).unwrap_err().kind(),
        CompileErrorKind::TooLarge
    );

    let layered = (0..4).fold(leaves(WIDTH), |below, _| {
        let layer: Vec<_> = (0..WIDTH)
            .map(|_| {
                aggregate_of(
                    realm,
                    below.iter().rev().take(WIDTH).map(|member| member.id),
                )
            })
            .collect();
        [below, layer].concat()
    });
    assert_eq!(
        Policies::compile(&layered).unwrap_err().kind(),
        CompileErrorKind::TooLarge,
        "shared members count as often as they are reached"
    );
}
