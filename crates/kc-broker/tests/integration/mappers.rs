use std::collections::BTreeSet;
use std::sync::Arc;

use crate::common::{Fixture, signed_in};
use async_trait::async_trait;
use kc_broker::{
    BrokerError, BrokerErrorKind, BrokerResult, BrokeredIdentity, CustomIdpMapper, IdpMappers,
    MappedUser,
};
use kc_core::built_in_client_role;
use kc_model::vocabulary::management::{self, role};
use kc_model::{
    AdminRoleMapping, CustomMapping, Group, GroupId, IdentityProvider, IdpClaimToRole,
    IdpHardcodedGroup, IdpHardcodedRole, IdpMapping, ProviderId, RealmContext, Role, RoleId,
    StringMap, SyncMode, User,
};
use serde_json::{Value, json};

const SUBJECT: &str = "u-1";
const STAFF: &str = "staff";
const SUPERUSER: &str = "superuser";
const ENGINEERS: &str = "engineers";
const CLAIMED_GROUP: &str = "claimed-group";
/// The configuration entry naming the group the custom mapper joins.
const GROUP_ENTRY: &str = "group";
const GROUPS_CLAIM: &str = "groups";
const ADMINS: &str = "admins";
const AUDITORS: &str = "auditors";

fn jane() -> Value {
    json!({
        "sub": SUBJECT,
        "preferred_username": "jane",
        "email": "jane@corp.example",
        "email_verified": true,
        "given_name": "Jane",
        "family_name": "Doe",
        "groups": ["engineering"],
    })
}

fn allowing_admin_roles(provider: IdentityProvider) -> IdentityProvider {
    IdentityProvider {
        admin_roles: AdminRoleMapping::Allowed,
        trust_email: true,
        ..provider
    }
}

fn trusted(provider: IdentityProvider) -> IdentityProvider {
    IdentityProvider {
        trust_email: true,
        ..provider
    }
}

/// A plain realm role, a realm role including `manage-users`, and `realm-admin`, each granted
/// by a mapper.
async fn granting_roles(f: &Fixture) -> [RoleId; 3] {
    let realm = f.realm.context();
    let manage_users = built_in_client_role(f.realm.id, management::CLIENT_ID, role::MANAGE_USERS);
    let realm_admin = built_in_client_role(f.realm.id, management::CLIENT_ID, role::REALM_ADMIN);
    let tx = f.tx().await;
    let staff = tx
        .roles()
        .create(Role::realm_role(
            RoleId::generate(),
            realm,
            STAFF.parse().unwrap(),
        ))
        .await
        .unwrap();
    let superuser = tx
        .roles()
        .create(Role {
            composites: BTreeSet::from([manage_users]),
            ..Role::realm_role(RoleId::generate(), realm, SUPERUSER.parse().unwrap())
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    for granted in [staff.id, superuser.id, realm_admin] {
        f.mapper(IdpMapping::HardcodedRole(IdpHardcodedRole {
            role: granted,
        }))
        .await;
    }
    [staff.id, superuser.id, realm_admin]
}

async fn roles_of(f: &Fixture, user: &User) -> BTreeSet<RoleId> {
    f.tx()
        .await
        .users()
        .role_mappings(f.realm.context(), user.id)
        .await
        .unwrap()
}

#[tokio::test]
async fn mappers_grant_admin_roles_only_when_the_provider_allows_it() {
    let refusing = Fixture::new([jane()], trusted).await;
    let [staff, superuser, realm_admin] = granting_roles(&refusing).await;
    let user = signed_in(refusing.log_in(SUBJECT).await);
    let held = roles_of(&refusing, &user).await;
    assert!(held.contains(&staff));
    assert!(!held.contains(&superuser), "it includes manage-users");
    assert!(!held.contains(&realm_admin));

    let allowing = Fixture::new([jane()], allowing_admin_roles).await;
    let granted = granting_roles(&allowing).await;
    let user = signed_in(allowing.log_in(SUBJECT).await);
    assert!(
        roles_of(&allowing, &user)
            .await
            .is_superset(&granted.into())
    );
}

/// A plain group, a group conferring `realm-admin` and its subgroup, each joined by a mapper.
async fn joining_groups(f: &Fixture) -> [GroupId; 3] {
    let realm = f.realm.context();
    let realm_admin = built_in_client_role(f.realm.id, management::CLIENT_ID, role::REALM_ADMIN);
    let tx = f.tx().await;
    let engineers = tx
        .groups()
        .create(Group::new(
            GroupId::generate(),
            realm,
            ENGINEERS.parse().unwrap(),
        ))
        .await
        .unwrap();
    let admins = tx
        .groups()
        .create(Group {
            role_mappings: BTreeSet::from([realm_admin]),
            ..Group::new(GroupId::generate(), realm, ADMINS.parse().unwrap())
        })
        .await
        .unwrap();
    let auditors = tx
        .groups()
        .create(Group::child_of(
            &admins,
            GroupId::generate(),
            AUDITORS.parse().unwrap(),
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let groups = [engineers.id, admins.id, auditors.id];
    for group in groups {
        f.mapper(IdpMapping::HardcodedGroup(IdpHardcodedGroup { group }))
            .await;
    }
    groups
}

async fn groups_of(f: &Fixture, user: &User) -> BTreeSet<GroupId> {
    f.tx()
        .await
        .users()
        .group_memberships(f.realm.context(), user.id)
        .await
        .unwrap()
        .into_iter()
        .collect()
}

#[tokio::test]
async fn groups_granting_admin_roles_are_joined_only_when_the_provider_allows_it() {
    let refusing = Fixture::new([jane()], trusted).await;
    let [engineers, ..] = joining_groups(&refusing).await;
    let user = signed_in(refusing.log_in(SUBJECT).await);
    assert_eq!(groups_of(&refusing, &user).await, [engineers].into());

    let allowing = Fixture::new([jane()], allowing_admin_roles).await;
    let joined = joining_groups(&allowing).await;
    let user = signed_in(allowing.log_in(SUBJECT).await);
    assert_eq!(groups_of(&allowing, &user).await, joined.into());
}

/// Joins the group its configuration names while the identity's `groups` claim lists
/// anything; fails without a group.
struct ClaimedGroup;

#[async_trait]
impl CustomIdpMapper for ClaimedGroup {
    async fn map(
        &self,
        _: RealmContext,
        config: &StringMap,
        user: MappedUser,
        identity: &BrokeredIdentity,
    ) -> BrokerResult<MappedUser> {
        tokio::task::yield_now().await;
        let group: GroupId = config
            .get(GROUP_ENTRY)
            .and_then(|group| group.parse().ok())
            .ok_or_else(|| BrokerError::misconfigured("no group configured"))?;
        let claimed = identity
            .claim(&GROUPS_CLAIM.parse().unwrap())
            .and_then(Value::as_array)
            .is_some_and(|groups| !groups.is_empty());
        Ok(if claimed {
            user.with_group(group)
        } else {
            user.without_group(group)
        })
    }
}

fn custom(group: Option<GroupId>) -> IdpMapping {
    IdpMapping::Custom(CustomMapping {
        provider: CLAIMED_GROUP.parse().unwrap(),
        config: group
            .map(|group| (GROUP_ENTRY.to_owned(), group.to_string()))
            .into_iter()
            .collect(),
    })
}

fn with_claimed_group(f: Fixture) -> Fixture {
    Fixture {
        broker: f
            .broker
            .clone()
            .with_mappers(IdpMappers::default().with_custom(
                ProviderId::parse(CLAIMED_GROUP).unwrap(),
                Arc::new(ClaimedGroup),
            )),
        ..f
    }
}

#[tokio::test]
async fn custom_mappers_run_asynchronously_and_join_groups() {
    let f = with_claimed_group(Fixture::new([jane()], trusted).await);
    let tx = f.tx().await;
    let engineers = tx
        .groups()
        .create(Group::new(
            GroupId::generate(),
            f.realm.context(),
            ENGINEERS.parse().unwrap(),
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    f.mapper(custom(Some(engineers.id))).await;

    let user = signed_in(f.log_in(SUBJECT).await);
    let memberships = f
        .tx()
        .await
        .users()
        .group_memberships(f.realm.context(), user.id)
        .await
        .unwrap();
    assert!(memberships.contains(&engineers.id));
}

#[tokio::test]
async fn failing_custom_mappers_fail_the_login() {
    let f = with_claimed_group(Fixture::new([jane()], trusted).await);
    f.mapper(custom(None)).await;
    let (session, params) = f.answer(SUBJECT).await;
    let identity = f.identify(session, &params).await.unwrap();
    let tx = f.tx().await;
    let error = f
        .broker
        .sign_in(f.context(tx.as_ref()), &f.provider, &identity)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), BrokerErrorKind::Misconfigured);
}

const AUDITOR: &str = "auditor";
const REVIEWER: &str = "reviewer";
const UNCLAIMED: &str = "auditors";

fn synchronizing(provider: IdentityProvider) -> IdentityProvider {
    IdentityProvider {
        sync_mode: SyncMode::Force,
        trust_email: true,
        ..provider
    }
}

#[tokio::test]
async fn synchronizing_logins_take_away_only_what_the_provider_granted() {
    let f = Fixture::new([jane()], synchronizing).await;
    let realm = f.realm.context();
    let tx = f.tx().await;
    let [auditor, reviewer] = [AUDITOR, REVIEWER]
        .map(|name| Role::realm_role(RoleId::generate(), realm, name.parse().unwrap()));
    let auditor = tx.roles().create(auditor).await.unwrap();
    let reviewer = tx.roles().create(reviewer).await.unwrap();
    tx.commit().await.unwrap();
    let hardcoded = f
        .mapper(IdpMapping::HardcodedRole(IdpHardcodedRole {
            role: auditor.id,
        }))
        .await;
    let user = signed_in(f.log_in(SUBJECT).await);
    assert!(roles_of(&f, &user).await.contains(&auditor.id));

    let tx = f.tx().await;
    tx.users()
        .grant_role(realm, user.id, reviewer.id)
        .await
        .unwrap();
    tx.identity_provider_mappers()
        .delete(realm, hardcoded.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    for role in [auditor.id, reviewer.id] {
        f.mapper(IdpMapping::ClaimToRole(IdpClaimToRole {
            claim: GROUPS_CLAIM.parse().unwrap(),
            value: UNCLAIMED.to_owned(),
            role,
        }))
        .await;
    }

    signed_in(f.log_in(SUBJECT).await);
    let held = roles_of(&f, &user).await;
    assert!(!held.contains(&auditor.id), "the provider granted it");
    assert!(held.contains(&reviewer.id), "an administrator granted it");
}
