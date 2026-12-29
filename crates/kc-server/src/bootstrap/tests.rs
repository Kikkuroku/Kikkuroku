use std::sync::Arc;

use kc_core::built_in_client_role;
use kc_model::vocabulary::management;
use kc_model::vocabulary::required_action::UPDATE_PASSWORD;
use kc_model::{
    Alias, Group, GroupId, ProvidedSecret, Realm, Role, RoleId, Secret, Timestamp, User, UserId,
    Username,
};
use kc_storage::Store;

use super::bootstrap;
use crate::config::{AdminClientConfig, BootstrapConfig, ServerConfig, StorageConfig};
use crate::open_store;

const ADMIN: &str = "admin";
const AUTOMATION: &str = "automation";
const SECRET: &str = "automation-secret-with-at-least-32-chars";

fn config() -> BootstrapConfig {
    BootstrapConfig {
        admin_username: Some(ADMIN.parse().unwrap()),
        admin_password: Some(Secret::new("admin-password")),
        admin_client: Some(AdminClientConfig {
            client_id: AUTOMATION.parse().unwrap(),
            secret: ProvidedSecret::parse(SECRET).unwrap(),
        }),
    }
}

async fn started(store: &Arc<dyn Store>, config: &BootstrapConfig) -> Realm {
    let system = ServerConfig::default().tenancy.system_tenant;
    bootstrap(store.as_ref(), &system, config, Timestamp::now())
        .await
        .unwrap()
        .1
}

async fn store() -> Arc<dyn Store> {
    open_store(&StorageConfig::Memory, None).await.unwrap()
}

async fn admin(store: &Arc<dyn Store>, realm: &Realm) -> Option<User> {
    let username: Username = ADMIN.parse().unwrap();
    let tx = store.begin(realm.context().tenant()).await.unwrap();
    let found = tx
        .users()
        .get_by_username(realm.context(), &username)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    found
}

async fn has_admin_client(store: &Arc<dyn Store>, realm: &Realm) -> bool {
    let tx = store.begin(realm.context().tenant()).await.unwrap();
    let found = tx
        .clients()
        .get_by_client_id(realm.context(), &AUTOMATION.parse().unwrap())
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    found.is_some()
}

/// A personal administrator account, as an operator creates before retiring the bootstrap one.
async fn appoint_another(store: &Arc<dyn Store>, realm: &Realm) {
    let tx = store.begin(realm.context().tenant()).await.unwrap();
    let user = tx
        .users()
        .create(User::new(
            UserId::generate(),
            realm.context(),
            "alice".parse().unwrap(),
            Timestamp::now(),
        ))
        .await
        .unwrap();
    let realm_admin = built_in_client_role(
        realm.id,
        management::CLIENT_ID,
        management::role::REALM_ADMIN,
    );
    tx.users()
        .grant_role(realm.context(), user.id, realm_admin)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn delete_admin(store: &Arc<dyn Store>, realm: &Realm) {
    let user = admin(store, realm).await.unwrap();
    let tx = store.begin(realm.context().tenant()).await.unwrap();
    assert!(tx.users().delete(realm.context(), user.id).await.unwrap());
    tx.commit().await.unwrap();
}

async fn delete_admin_client(store: &Arc<dyn Store>, realm: &Realm) {
    let tx = store.begin(realm.context().tenant()).await.unwrap();
    let client = tx
        .clients()
        .get_by_client_id(realm.context(), &AUTOMATION.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(
        tx.clients()
            .delete(realm.context(), client.id)
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn the_first_start_creates_the_admin_and_the_admin_client() {
    let store = store().await;
    let realm = started(&store, &config()).await;
    assert!(admin(&store, &realm).await.is_some());
    assert!(has_admin_client(&store, &realm).await);
}

#[tokio::test]
async fn the_bootstrap_admin_must_change_the_password() {
    let store = store().await;
    let realm = started(&store, &config()).await;
    let admin = admin(&store, &realm).await.unwrap();
    let required: Vec<&str> = admin.required_actions.iter().map(Alias::as_str).collect();
    assert_eq!(required, [UPDATE_PASSWORD]);
}

#[tokio::test]
async fn bootstrap_creates_no_admin_when_another_administrator_exists() {
    let store = store().await;
    let realm = started(&store, &config()).await;
    appoint_another(&store, &realm).await;
    delete_admin(&store, &realm).await;
    started(&store, &config()).await;
    assert!(admin(&store, &realm).await.is_none());
}

#[tokio::test]
async fn a_renamed_bootstrap_admin_is_not_created_again() {
    let store = store().await;
    let realm = started(&store, &config()).await;
    let renamed = User {
        username: "root".parse().unwrap(),
        ..admin(&store, &realm).await.unwrap()
    };
    let tx = store.begin(realm.context().tenant()).await.unwrap();
    tx.users().update(renamed).await.unwrap();
    tx.commit().await.unwrap();
    started(&store, &config()).await;
    assert!(admin(&store, &realm).await.is_none());
}

#[tokio::test]
async fn bootstrap_creates_no_admin_client_when_an_administrator_exists() {
    let store = store().await;
    let realm = started(&store, &config()).await;
    delete_admin_client(&store, &realm).await;
    started(&store, &config()).await;
    assert!(!has_admin_client(&store, &realm).await);
}

#[tokio::test]
async fn an_admin_client_configured_later_is_not_created_beside_an_administrator() {
    let store = store().await;
    let people_only = BootstrapConfig {
        admin_client: None,
        ..config()
    };
    let realm = started(&store, &people_only).await;
    started(&store, &config()).await;
    assert!(!has_admin_client(&store, &realm).await);
}

#[tokio::test]
async fn an_installation_left_without_administrators_is_bootstrapped_again() {
    let store = store().await;
    let realm = started(&store, &config()).await;
    delete_admin_client(&store, &realm).await;
    delete_admin(&store, &realm).await;
    started(&store, &config()).await;
    assert!(admin(&store, &realm).await.is_some());
    assert!(has_admin_client(&store, &realm).await);
}

fn realm_admin(realm: &Realm) -> RoleId {
    built_in_client_role(
        realm.id,
        management::CLIENT_ID,
        management::role::REALM_ADMIN,
    )
}

/// An administrator who holds `realm-admin` only as a member of a subgroup of a group mapped
/// to a role that contains it.
async fn appoint_through_a_group(store: &Arc<dyn Store>, realm: &Realm) {
    let ctx = realm.context();
    let tx = store.begin(ctx.tenant()).await.unwrap();
    let operators = tx
        .roles()
        .create(
            Role::realm_role(RoleId::generate(), ctx, "operators".parse().unwrap())
                .with_composites([realm_admin(realm)]),
        )
        .await
        .unwrap();
    let staff = tx
        .groups()
        .create(
            Group::new(GroupId::generate(), ctx, "staff".parse().unwrap())
                .with_roles([operators.id]),
        )
        .await
        .unwrap();
    let leads = tx
        .groups()
        .create(Group::child_of(
            &staff,
            GroupId::generate(),
            "leads".parse().unwrap(),
        ))
        .await
        .unwrap();
    let user = tx
        .users()
        .create(User::new(
            UserId::generate(),
            ctx,
            "bob".parse().unwrap(),
            Timestamp::now(),
        ))
        .await
        .unwrap();
    tx.users().join_group(ctx, user.id, leads.id).await.unwrap();
    tx.commit().await.unwrap();
}

/// An administrator who holds `realm-admin` only through a composite role mapped directly.
async fn appoint_through_a_composite(store: &Arc<dyn Store>, realm: &Realm) {
    let ctx = realm.context();
    let tx = store.begin(ctx.tenant()).await.unwrap();
    let operators = tx
        .roles()
        .create(
            Role::realm_role(RoleId::generate(), ctx, "operators".parse().unwrap())
                .with_composites([realm_admin(realm)]),
        )
        .await
        .unwrap();
    let user = tx
        .users()
        .create(User::new(
            UserId::generate(),
            ctx,
            "carol".parse().unwrap(),
            Timestamp::now(),
        ))
        .await
        .unwrap();
    tx.users()
        .grant_role(ctx, user.id, operators.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn retire_the_bootstrap_accounts(store: &Arc<dyn Store>, realm: &Realm) {
    delete_admin_client(store, realm).await;
    delete_admin(store, realm).await;
}

#[tokio::test]
async fn an_administrator_through_a_group_keeps_the_bootstrap_away() {
    let store = store().await;
    let realm = started(&store, &config()).await;
    appoint_through_a_group(&store, &realm).await;
    retire_the_bootstrap_accounts(&store, &realm).await;
    started(&store, &config()).await;
    assert!(admin(&store, &realm).await.is_none());
    assert!(!has_admin_client(&store, &realm).await);
}

#[tokio::test]
async fn an_administrator_through_a_composite_role_keeps_the_bootstrap_away() {
    let store = store().await;
    let realm = started(&store, &config()).await;
    appoint_through_a_composite(&store, &realm).await;
    retire_the_bootstrap_accounts(&store, &realm).await;
    started(&store, &config()).await;
    assert!(admin(&store, &realm).await.is_none());
    assert!(!has_admin_client(&store, &realm).await);
}

#[tokio::test]
async fn a_group_without_members_administers_nothing() {
    let store = store().await;
    let realm = started(&store, &config()).await;
    let ctx = realm.context();
    let tx = store.begin(ctx.tenant()).await.unwrap();
    tx.groups()
        .create(
            Group::new(GroupId::generate(), ctx, "staff".parse().unwrap())
                .with_roles([realm_admin(&realm)]),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    retire_the_bootstrap_accounts(&store, &realm).await;
    started(&store, &config()).await;
    assert!(admin(&store, &realm).await.is_some());
}
