mod common;

use std::collections::BTreeSet;

use axum::http::StatusCode;
use common::{Harness, REALM, TENANT, admin_path, created_id};
use kc_model::authz::{
    AdminPermission, ClientAccess, Effect, Grant, GroupAccess, Policy, PolicyRule, Targets,
    UserAccess,
};
use kc_model::{AdminPermissionId, ClientId, GroupId, PolicyId, UserId};
use serde_json::json;

const AUDITOR: &str = "auditor";
const ALICE: &str = "alice";
const BOB: &str = "bob";
const STAFF: &str = "staff";
const WEB: &str = "web";
const API: &str = "api";
const SELECTS_AUDITOR: &str = "selects the auditor";
const PERMISSION: &str = "permission";
const REDIRECT_URI: &str = "https://app.example.com/cb";

/// A realm with an auditor holding no admin role, and a policy selecting the auditor.
struct Fixture {
    harness: Harness,
    admin: String,
    auditor: String,
    policy: PolicyId,
}

impl Fixture {
    async fn new() -> Self {
        let harness = Harness::new().await;
        let admin = harness.admin().await;
        let auditor_id: UserId = user(&harness, &admin, AUDITOR).await.parse().unwrap();
        let policy = Policy::new(
            PolicyId::generate(),
            harness.realm(TENANT, REALM).await.context(),
            SELECTS_AUDITOR.parse().unwrap(),
            PolicyRule::Users(BTreeSet::from([auditor_id])),
        );
        let tenant = harness.find_tenant(TENANT).await;
        let tx = harness.store.begin(tenant.context()).await.unwrap();
        tx.policies().create(policy.clone()).await.unwrap();
        tx.commit().await.unwrap();
        let auditor = harness.user_token(TENANT, REALM, auditor_id, true).await;
        Self {
            harness,
            admin,
            auditor,
            policy: policy.id,
        }
    }

    /// Stores permissions granting `grants` to the auditor, each with its effect.
    async fn permit(&self, grants: Vec<(Grant, Effect)>) {
        let realm = self.harness.realm(TENANT, REALM).await.context();
        let tenant = self.harness.find_tenant(TENANT).await;
        let tx = self.harness.store.begin(tenant.context()).await.unwrap();
        for (index, (grant, effect)) in grants.into_iter().enumerate() {
            let permission = AdminPermission::new(
                AdminPermissionId::generate(),
                realm,
                format!("{PERMISSION}-{index}").parse().unwrap(),
                grant,
                [self.policy],
            )
            .with_effect(effect);
            tx.admin_permissions().create(permission).await.unwrap();
        }
        tx.commit().await.unwrap();
    }

    async fn status(&self, path: &str) -> StatusCode {
        self.harness
            .get(&admin_path(path), &self.auditor)
            .await
            .status
    }
}

async fn user(harness: &Harness, admin: &str, username: &str) -> String {
    created_id(harness, admin, "/users", json!({"username": username})).await
}

fn users(targets: Targets<UserId>, access: UserAccess) -> Grant {
    Grant::Users {
        users: targets,
        access: BTreeSet::from([access]),
    }
}

#[tokio::test]
async fn permissions_let_admins_without_roles_act_on_single_users() {
    let fixture = Fixture::new().await;
    let alice = user(&fixture.harness, &fixture.admin, ALICE).await;
    let bob = user(&fixture.harness, &fixture.admin, BOB).await;
    assert_eq!(
        fixture.status(&format!("/users/{alice}")).await,
        StatusCode::FORBIDDEN
    );

    let only_alice = Targets::Only(BTreeSet::from([alice.parse().unwrap()]));
    fixture
        .permit(vec![(users(only_alice, UserAccess::View), Effect::Permit)])
        .await;
    assert_eq!(
        fixture.status(&format!("/users/{alice}")).await,
        StatusCode::OK
    );
    assert_eq!(
        fixture.status(&format!("/users/{alice}/credentials")).await,
        StatusCode::OK
    );
    assert_eq!(
        fixture.status(&format!("/users/{bob}")).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        fixture.status("/users").await,
        StatusCode::FORBIDDEN,
        "listings need roles"
    );
    let renamed = fixture
        .harness
        .put(
            &admin_path(&format!("/users/{alice}")),
            &fixture.auditor,
            json!({"username": ALICE, "firstName": "Alice"}),
        )
        .await;
    assert_eq!(
        renamed.status,
        StatusCode::FORBIDDEN,
        "view does not allow managing"
    );
}

#[tokio::test]
async fn the_most_specific_permission_decides_for_a_user() {
    let fixture = Fixture::new().await;
    let alice = user(&fixture.harness, &fixture.admin, ALICE).await;
    let bob = user(&fixture.harness, &fixture.admin, BOB).await;
    let not_bob = Targets::Only(BTreeSet::from([bob.parse().unwrap()]));
    fixture
        .permit(vec![
            (users(Targets::All, UserAccess::Manage), Effect::Permit),
            (users(not_bob, UserAccess::Manage), Effect::Deny),
        ])
        .await;
    let delete = |user: String| {
        let harness = &fixture.harness;
        let auditor = &fixture.auditor;
        async move {
            harness
                .delete(&admin_path(&format!("/users/{user}")), auditor)
                .await
                .status
        }
    };
    assert_eq!(delete(bob).await, StatusCode::FORBIDDEN);
    assert_eq!(delete(alice).await, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn group_member_access_reaches_members_of_subgroups() {
    let fixture = Fixture::new().await;
    let staff: GroupId = created_id(
        &fixture.harness,
        &fixture.admin,
        "/groups",
        json!({"name": STAFF}),
    )
    .await
    .parse()
    .unwrap();
    let leads = created_id(
        &fixture.harness,
        &fixture.admin,
        "/groups",
        json!({"name": "leads", "parentId": staff}),
    )
    .await;
    let alice = user(&fixture.harness, &fixture.admin, ALICE).await;
    let joined = fixture
        .harness
        .put(
            &admin_path(&format!("/users/{alice}/groups/{leads}")),
            &fixture.admin,
            json!({}),
        )
        .await;
    assert!(joined.status.is_success(), "{}", joined.body);
    fixture
        .permit(vec![(
            Grant::Groups {
                groups: Targets::Only(BTreeSet::from([staff])),
                access: BTreeSet::from([GroupAccess::ViewMembers, GroupAccess::View]),
            },
            Effect::Permit,
        )])
        .await;
    assert_eq!(
        fixture.status(&format!("/users/{alice}")).await,
        StatusCode::OK
    );
    assert_eq!(
        fixture.status(&format!("/groups/{staff}")).await,
        StatusCode::OK
    );
    assert_eq!(
        fixture.status(&format!("/groups/{leads}")).await,
        StatusCode::FORBIDDEN,
        "group access is not inherited by subgroups"
    );
}

#[tokio::test]
async fn client_permissions_cover_the_clients_they_name() {
    let fixture = Fixture::new().await;
    let client = |client_id: &'static str| {
        created_id(
            &fixture.harness,
            &fixture.admin,
            "/clients",
            json!({"clientId": client_id, "oidc": {"redirectUris": [REDIRECT_URI]}}),
        )
    };
    let web: ClientId = client(WEB).await.parse().unwrap();
    let api = client(API).await;
    fixture
        .permit(vec![(
            Grant::Clients {
                clients: Targets::Only(BTreeSet::from([web])),
                access: BTreeSet::from([ClientAccess::View, ClientAccess::Manage]),
            },
            Effect::Permit,
        )])
        .await;
    let read = fixture
        .harness
        .get(&admin_path(&format!("/clients/{web}")), &fixture.auditor)
        .await;
    assert_eq!(read.status, StatusCode::OK);
    let updated = fixture
        .harness
        .put(
            &admin_path(&format!("/clients/{web}")),
            &fixture.auditor,
            read.body,
        )
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.body);
    assert_eq!(
        fixture.status(&format!("/clients/{api}")).await,
        StatusCode::FORBIDDEN
    );
}
