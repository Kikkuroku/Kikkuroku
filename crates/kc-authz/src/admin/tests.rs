use std::collections::BTreeSet;

use kc_model::authz::{
    AdminPermission, ClientAccess, Effect, Grant, GroupAccess, GroupTargets, Policy, PolicyRule,
    Targets, UserAccess,
};
use kc_model::{
    AdminPermissionId, ClientId, GroupId, PermissionName, PolicyId, PolicyName, RealmContext,
    RealmId, TenantContext, TenantId, Timestamp, UserId,
};

use super::*;

const NAME: &str = "name";

/// A realm with one policy per admin, selecting that admin.
struct Admins {
    realm: RealmContext,
    alice: UserId,
    carol: UserId,
    policies: Vec<Policy>,
}

impl Admins {
    fn new() -> Self {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let (alice, carol) = (UserId::generate(), UserId::generate());
        let policies = [alice, carol]
            .into_iter()
            .map(|admin| {
                Policy::new(
                    PolicyId::generate(),
                    realm,
                    NAME.parse::<PolicyName>().unwrap(),
                    PolicyRule::Users(BTreeSet::from([admin])),
                )
            })
            .collect();
        Self {
            realm,
            alice,
            carol,
            policies,
        }
    }

    /// The policy selecting `admin`.
    fn of(&self, admin: UserId) -> PolicyId {
        let index = usize::from(admin == self.carol);
        self.policies[index].id
    }

    fn permission(&self, admin: UserId, grant: Grant, effect: Effect) -> AdminPermission {
        AdminPermission::new(
            AdminPermissionId::generate(),
            self.realm,
            NAME.parse::<PermissionName>().unwrap(),
            grant,
            [self.of(admin)],
        )
        .with_effect(effect)
    }

    fn decide(
        &self,
        permissions: Vec<AdminPermission>,
        admin: UserId,
        request: &AccessRequest,
    ) -> Option<Decision> {
        AdminPermissions::compile(&self.policies, permissions)
            .unwrap()
            .decide(&Identity::new(Timestamp::now()).with_user(admin), request)
    }
}

fn users(targets: Targets<UserId>, access: UserAccess) -> Grant {
    Grant::Users {
        targets,
        access: BTreeSet::from([access]),
    }
}

fn members(targets: GroupTargets, access: GroupAccess) -> Grant {
    Grant::Groups {
        targets,
        access: BTreeSet::from([access]),
    }
}

fn view(user: UserId, lineage: Vec<BTreeSet<GroupId>>) -> AccessRequest {
    AccessRequest::User {
        user,
        lineage,
        access: UserAccess::View,
    }
}

#[test]
fn the_most_specific_permission_decides() {
    let admins = Admins::new();
    let (bob, dave) = (UserId::generate(), UserId::generate());
    let everyone = admins.permission(
        admins.alice,
        users(Targets::All, UserAccess::View),
        Effect::Permit,
    );
    let not_bob = admins.permission(
        admins.alice,
        users(Targets::Only(BTreeSet::from([bob])), UserAccess::View),
        Effect::Deny,
    );
    let permissions = vec![everyone, not_bob];
    assert_eq!(
        admins.decide(permissions.clone(), admins.alice, &view(dave, vec![])),
        Some(Decision::Permit)
    );
    assert_eq!(
        admins.decide(permissions.clone(), admins.alice, &view(bob, vec![])),
        Some(Decision::Deny)
    );
    assert_eq!(
        admins.decide(permissions, admins.carol, &view(dave, vec![])),
        None
    );

    let nobody = admins.permission(
        admins.alice,
        users(Targets::All, UserAccess::View),
        Effect::Deny,
    );
    let only_bob = admins.permission(
        admins.alice,
        users(Targets::Only(BTreeSet::from([bob])), UserAccess::View),
        Effect::Permit,
    );
    let permissions = vec![nobody, only_bob];
    assert_eq!(
        admins.decide(permissions.clone(), admins.alice, &view(bob, vec![])),
        Some(Decision::Permit)
    );
    assert_eq!(
        admins.decide(permissions, admins.alice, &view(dave, vec![])),
        Some(Decision::Deny)
    );
}

#[test]
fn permissions_of_other_admins_do_not_apply() {
    let admins = Admins::new();
    let bob = UserId::generate();
    let carol_sees_everyone = admins.permission(
        admins.carol,
        users(Targets::All, UserAccess::View),
        Effect::Permit,
    );
    let alice_sees_bob = admins.permission(
        admins.alice,
        users(Targets::Only(BTreeSet::from([bob])), UserAccess::View),
        Effect::Permit,
    );
    assert_eq!(
        admins.decide(
            vec![carol_sees_everyone, alice_sees_bob],
            admins.carol,
            &view(bob, vec![])
        ),
        Some(Decision::Permit),
        "a permission selecting someone else does not deny carol"
    );
}

#[test]
fn member_access_reaches_subgroups_and_the_nearest_group_decides() {
    let admins = Admins::new();
    let (staff, leads) = (GroupId::generate(), GroupId::generate());
    let lead = UserId::generate();
    let lineage = vec![BTreeSet::from([leads]), BTreeSet::from([staff])];
    let staff_members = admins.permission(
        admins.alice,
        members(
            GroupTargets::Only(BTreeSet::from([staff])),
            GroupAccess::ViewMembers,
        ),
        Effect::Permit,
    );
    assert_eq!(
        admins.decide(
            vec![staff_members.clone()],
            admins.alice,
            &view(lead, lineage.clone())
        ),
        Some(Decision::Permit)
    );
    let not_leads = admins.permission(
        admins.alice,
        members(
            GroupTargets::Subtrees(BTreeSet::from([leads])),
            GroupAccess::ViewMembers,
        ),
        Effect::Deny,
    );
    assert_eq!(
        admins.decide(
            vec![staff_members, not_leads],
            admins.alice,
            &view(lead, lineage.clone())
        ),
        Some(Decision::Deny)
    );
    let any_group = admins.permission(
        admins.alice,
        members(GroupTargets::All, GroupAccess::ViewMembers),
        Effect::Permit,
    );
    assert_eq!(
        admins.decide(vec![any_group.clone()], admins.alice, &view(lead, lineage)),
        Some(Decision::Permit)
    );
    assert_eq!(
        admins.decide(vec![any_group], admins.alice, &view(lead, vec![])),
        None,
        "users in no group are not reached through groups"
    );
}

#[test]
fn a_denial_wins_within_a_level_and_access_is_exact() {
    let admins = Admins::new();
    let bob = UserId::generate();
    let both = vec![
        admins.permission(
            admins.alice,
            users(Targets::All, UserAccess::View),
            Effect::Permit,
        ),
        admins.permission(
            admins.alice,
            users(Targets::All, UserAccess::View),
            Effect::Deny,
        ),
    ];
    assert_eq!(
        admins.decide(both, admins.alice, &view(bob, vec![])),
        Some(Decision::Deny)
    );
    let managing = vec![admins.permission(
        admins.alice,
        users(Targets::All, UserAccess::Manage),
        Effect::Permit,
    )];
    assert_eq!(
        admins.decide(managing, admins.alice, &view(bob, vec![])),
        None,
        "manage does not imply view"
    );
}

#[test]
fn entities_of_other_types_decide_by_their_own_grants() {
    let admins = Admins::new();
    let (web, api) = (ClientId::generate(), ClientId::generate());
    let clients = |targets, effect| {
        admins.permission(
            admins.alice,
            Grant::Clients {
                targets,
                access: BTreeSet::from([ClientAccess::Manage]),
            },
            effect,
        )
    };
    let permissions = vec![
        clients(Targets::All, Effect::Permit),
        clients(Targets::Only(BTreeSet::from([api])), Effect::Deny),
    ];
    let manage = |client| AccessRequest::Client {
        client,
        access: ClientAccess::Manage,
    };
    assert_eq!(
        admins.decide(permissions.clone(), admins.alice, &manage(web)),
        Some(Decision::Permit)
    );
    assert_eq!(
        admins.decide(permissions.clone(), admins.alice, &manage(api)),
        Some(Decision::Deny)
    );
    let group = AccessRequest::Group {
        group: GroupId::generate(),
        ancestors: Vec::new(),
        access: GroupAccess::View,
    };
    assert_eq!(admins.decide(permissions, admins.alice, &group), None);
}

#[test]
fn group_access_reaches_subgroups_through_subtrees_only() {
    let admins = Admins::new();
    let (staff, leads, interns) = (
        GroupId::generate(),
        GroupId::generate(),
        GroupId::generate(),
    );
    let manage = |group, ancestors| AccessRequest::Group {
        group,
        ancestors,
        access: GroupAccess::Manage,
    };
    let interns_request = manage(interns, vec![leads, staff]);
    let grant = |targets, effect| {
        admins.permission(admins.alice, members(targets, GroupAccess::Manage), effect)
    };
    let only_staff = grant(GroupTargets::Only(BTreeSet::from([staff])), Effect::Permit);
    let staff_subtree = grant(
        GroupTargets::Subtrees(BTreeSet::from([staff])),
        Effect::Permit,
    );
    assert_eq!(
        admins.decide(
            vec![only_staff.clone()],
            admins.alice,
            &manage(staff, vec![])
        ),
        Some(Decision::Permit)
    );
    assert_eq!(
        admins.decide(vec![only_staff], admins.alice, &interns_request),
        None,
        "named groups do not reach their subgroups"
    );
    assert_eq!(
        admins.decide(vec![staff_subtree.clone()], admins.alice, &interns_request),
        Some(Decision::Permit)
    );
    let not_leads = grant(
        GroupTargets::Subtrees(BTreeSet::from([leads])),
        Effect::Deny,
    );
    assert_eq!(
        admins.decide(
            vec![staff_subtree.clone(), not_leads.clone()],
            admins.alice,
            &interns_request
        ),
        Some(Decision::Deny),
        "the nearest subtree decides"
    );
    assert_eq!(
        admins.decide(
            vec![staff_subtree, not_leads],
            admins.alice,
            &manage(staff, vec![])
        ),
        Some(Decision::Permit)
    );
    let everything = grant(GroupTargets::All, Effect::Permit);
    assert_eq!(
        admins.decide(vec![everything], admins.alice, &interns_request),
        Some(Decision::Permit)
    );
}

#[test]
fn delegating_for_group_members_is_its_own_access() {
    let admins = Admins::new();
    let staff = GroupId::generate();
    let member = UserId::generate();
    let delegate = |user| AccessRequest::User {
        user,
        lineage: vec![BTreeSet::from([staff])],
        access: UserAccess::Delegate,
    };
    let delegating = admins.permission(
        admins.alice,
        members(
            GroupTargets::Only(BTreeSet::from([staff])),
            GroupAccess::DelegateMembers,
        ),
        Effect::Permit,
    );
    assert_eq!(
        admins.decide(vec![delegating.clone()], admins.alice, &delegate(member)),
        Some(Decision::Permit)
    );
    let impersonating = admins.permission(
        admins.alice,
        members(GroupTargets::All, GroupAccess::ImpersonateMembers),
        Effect::Permit,
    );
    assert_eq!(
        admins.decide(vec![impersonating], admins.alice, &delegate(member)),
        None,
        "impersonation does not let anyone act as a delegate"
    );
    assert_eq!(
        admins.decide(
            vec![delegating],
            admins.alice,
            &view(member, vec![BTreeSet::from([staff])])
        ),
        None
    );
}

#[test]
fn explanations_name_the_permissions_and_policies_that_decided() {
    let admins = Admins::new();
    let bob = UserId::generate();
    let everyone = admins.permission(
        admins.alice,
        users(Targets::All, UserAccess::View),
        Effect::Permit,
    );
    let not_bob = admins.permission(
        admins.alice,
        users(Targets::Only(BTreeSet::from([bob])), UserAccess::View),
        Effect::Deny,
    );
    let carols = admins.permission(
        admins.carol,
        users(Targets::Only(BTreeSet::from([bob])), UserAccess::View),
        Effect::Permit,
    );
    let unrelated = admins.permission(
        admins.alice,
        users(Targets::All, UserAccess::Manage),
        Effect::Permit,
    );
    let permissions = AdminPermissions::compile(
        &admins.policies,
        vec![everyone.clone(), not_bob.clone(), carols.clone(), unrelated],
    )
    .unwrap();
    let alice = Identity::new(Timestamp::now()).with_user(admins.alice);
    let explained = permissions.explain(&alice, &view(bob, vec![]));
    assert_eq!(explained.decision, Some(Decision::Deny));
    let summary: Vec<(AdminPermissionId, usize, bool, bool)> = explained
        .covering
        .iter()
        .map(|covering| {
            (
                covering.permission.id,
                covering.level,
                covering.applies,
                covering.decided,
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            (not_bob.id, 0, true, true),
            (carols.id, 0, false, false),
            (everyone.id, 1, true, false),
        ]
    );
    let carols_policy = &explained.covering[1].policies;
    assert_eq!(carols_policy, &[(admins.of(admins.carol), Decision::Deny)]);
}
