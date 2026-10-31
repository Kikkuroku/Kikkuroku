use std::collections::{BTreeMap, BTreeSet};

use kc_model::authz::{
    AdminPermission, DecisionStrategy, Effect, Grant, GroupAccess, GroupTargets, Logic, Policy,
    PolicyOwner, PolicyRule, RoleRequirement, Targets, UserAccess,
};
use kc_model::{AdminPermissionId, PolicyId, Realm, RealmId};

use super::{Fixture, assert_kind, parse};
use crate::{ErrorKind, Store};

mod names {
    pub(super) const TENANT: &str = "acme";
    pub(super) const OTHER_REALM: &str = "other";
    pub(super) const ALICE: &str = "alice";
    pub(super) const AUDITOR: &str = "auditor";
    pub(super) const STAFF: &str = "staff";
    pub(super) const ADMINS: &str = "admins";
    pub(super) const AUDITORS: &str = "auditors";
    pub(super) const BOTH: &str = "both";
    pub(super) const VIEW_USERS: &str = "view users";
    pub(super) const MANAGE_STAFF: &str = "manage staff";
}

pub async fn policies(store: &dyn Store) {
    use names::{ADMINS, ALICE, AUDITOR, AUDITORS, BOTH, OTHER_REALM, TENANT, VIEW_USERS};

    let f = Fixture::new(store, TENANT).await;
    let tx = f.tx(store).await;
    let policies = tx.policies();
    let alice = tx.users().create(f.user(ALICE)).await.unwrap();
    let auditor = tx.roles().create(f.realm_role(AUDITOR)).await.unwrap();
    let policy = |name: &str, rule| Policy::new(PolicyId::generate(), f.realm, parse(name), rule);

    let auditors = policies
        .create(policy(
            AUDITORS,
            PolicyRule::Roles(BTreeMap::from([(auditor.id, RoleRequirement::Required)])),
        ))
        .await
        .unwrap();
    let admins = policies
        .create(policy(
            ADMINS,
            PolicyRule::Users(BTreeSet::from([alice.id])),
        ))
        .await
        .unwrap();
    assert_kind(
        policies
            .create(policy(ADMINS, PolicyRule::Users(BTreeSet::new())))
            .await,
        ErrorKind::Duplicate,
    );
    let aggregate = |members: BTreeSet<PolicyId>| PolicyRule::Aggregate {
        policies: members,
        strategy: DecisionStrategy::Affirmative,
    };
    let both = policies
        .create(policy(
            BOTH,
            aggregate(BTreeSet::from([auditors.id, admins.id])),
        ))
        .await
        .unwrap();
    assert_kind(
        policies
            .create(policy(
                VIEW_USERS,
                aggregate(BTreeSet::from([PolicyId::generate()])),
            ))
            .await,
        ErrorKind::InvalidReference,
    );
    let names = |found: Vec<Policy>| {
        found
            .into_iter()
            .map(|p| p.name.to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        names(policies.list(f.realm, PolicyOwner::Realm).await.unwrap()),
        [ADMINS, AUDITORS, BOTH]
    );
    assert_eq!(
        policies
            .get(f.realm, PolicyOwner::Realm, both.id)
            .await
            .unwrap(),
        Some(both.clone())
    );

    let negated = policies
        .update(Policy {
            logic: Logic::Negative,
            ..auditors.clone()
        })
        .await
        .unwrap();
    assert_eq!(
        policies
            .get(f.realm, PolicyOwner::Realm, auditors.id)
            .await
            .unwrap(),
        Some(negated)
    );
    assert_kind(
        policies
            .update(Policy {
                name: parse(ADMINS),
                ..auditors.clone()
            })
            .await,
        ErrorKind::Duplicate,
    );
    assert_kind(
        policies
            .update(Policy {
                rule: aggregate(BTreeSet::from([PolicyId::generate()])),
                ..both.clone()
            })
            .await,
        ErrorKind::InvalidReference,
    );
    assert_kind(
        policies
            .update(policy(BOTH, PolicyRule::Users(BTreeSet::new())))
            .await,
        ErrorKind::NotFound,
    );

    assert_kind(
        policies
            .delete(f.realm, PolicyOwner::Realm, auditors.id)
            .await,
        ErrorKind::Constraint,
    );
    let permission = tx
        .admin_permissions()
        .create(AdminPermission::new(
            AdminPermissionId::generate(),
            f.realm,
            parse(VIEW_USERS),
            Grant::Users {
                targets: Targets::All,
                access: BTreeSet::from([UserAccess::View]),
            },
            [both.id],
        ))
        .await
        .unwrap();
    assert_kind(
        policies.delete(f.realm, PolicyOwner::Realm, both.id).await,
        ErrorKind::Constraint,
    );
    assert!(
        tx.admin_permissions()
            .delete(f.realm, permission.id)
            .await
            .unwrap()
    );
    assert!(
        policies
            .delete(f.realm, PolicyOwner::Realm, both.id)
            .await
            .unwrap()
    );
    assert!(
        policies
            .delete(f.realm, PolicyOwner::Realm, auditors.id)
            .await
            .unwrap()
    );
    assert!(
        !policies
            .delete(f.realm, PolicyOwner::Realm, auditors.id)
            .await
            .unwrap()
    );
    assert_eq!(
        names(policies.list(f.realm, PolicyOwner::Realm).await.unwrap()),
        [ADMINS]
    );

    let other = tx
        .realms()
        .create(Realm::new(
            RealmId::generate(),
            f.tenant,
            parse(OTHER_REALM),
        ))
        .await
        .unwrap()
        .context();
    assert_eq!(
        policies
            .get(other, PolicyOwner::Realm, admins.id)
            .await
            .unwrap(),
        None
    );
    assert_eq!(policies.list(other, PolicyOwner::Realm).await.unwrap(), []);
    assert!(
        !policies
            .delete(other, PolicyOwner::Realm, admins.id)
            .await
            .unwrap()
    );
}

pub async fn admin_permissions(store: &dyn Store) {
    use names::{ALICE, MANAGE_STAFF, STAFF, TENANT, VIEW_USERS};

    let f = Fixture::new(store, TENANT).await;
    let tx = f.tx(store).await;
    let permissions = tx.admin_permissions();
    let alice = tx.users().create(f.user(ALICE)).await.unwrap();
    let staff = tx.groups().create(f.group(STAFF)).await.unwrap();
    let admins = tx
        .policies()
        .create(Policy::new(
            PolicyId::generate(),
            f.realm,
            parse(ALICE),
            PolicyRule::Users(BTreeSet::from([alice.id])),
        ))
        .await
        .unwrap();
    let permission = |name: &str, grant, policies: &[PolicyId]| {
        AdminPermission::new(
            AdminPermissionId::generate(),
            f.realm,
            parse(name),
            grant,
            policies.iter().copied(),
        )
    };
    let view_users = Grant::Users {
        targets: Targets::All,
        access: BTreeSet::from([UserAccess::View]),
    };

    let viewing = permissions
        .create(permission(VIEW_USERS, view_users.clone(), &[admins.id]))
        .await
        .unwrap();
    assert_kind(
        permissions
            .create(permission(VIEW_USERS, view_users.clone(), &[admins.id]))
            .await,
        ErrorKind::Duplicate,
    );
    assert_kind(
        permissions
            .create(permission(
                MANAGE_STAFF,
                view_users,
                &[PolicyId::generate()],
            ))
            .await,
        ErrorKind::InvalidReference,
    );
    let managing = permissions
        .create(
            permission(
                MANAGE_STAFF,
                Grant::Groups {
                    targets: GroupTargets::Subtrees(BTreeSet::from([staff.id])),
                    access: BTreeSet::from([GroupAccess::ManageMembers, GroupAccess::View]),
                },
                &[admins.id],
            )
            .with_effect(Effect::Deny),
        )
        .await
        .unwrap();
    let names = |found: Vec<AdminPermission>| {
        found
            .into_iter()
            .map(|p| p.name.to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        names(permissions.list(f.realm).await.unwrap()),
        [MANAGE_STAFF, VIEW_USERS]
    );
    assert_eq!(
        permissions.get(f.realm, managing.id).await.unwrap(),
        Some(managing.clone())
    );

    let affirmative = permissions
        .update(viewing.clone().with_strategy(DecisionStrategy::Affirmative))
        .await
        .unwrap();
    assert_eq!(
        permissions.get(f.realm, viewing.id).await.unwrap(),
        Some(affirmative)
    );
    assert_kind(
        permissions
            .update(AdminPermission {
                policies: BTreeSet::from([PolicyId::generate()]),
                ..viewing.clone()
            })
            .await,
        ErrorKind::InvalidReference,
    );
    assert_kind(
        permissions
            .update(AdminPermission {
                name: parse(MANAGE_STAFF),
                ..viewing.clone()
            })
            .await,
        ErrorKind::Duplicate,
    );

    assert!(tx.groups().delete(f.realm, staff.id).await.unwrap());
    assert_eq!(
        permissions.get(f.realm, managing.id).await.unwrap(),
        Some(managing.clone()),
        "deleting an entity a grant names leaves the permission"
    );
    assert!(permissions.delete(f.realm, managing.id).await.unwrap());
    assert!(!permissions.delete(f.realm, managing.id).await.unwrap());
    assert_eq!(
        names(permissions.list(f.realm).await.unwrap()),
        [VIEW_USERS]
    );
}
