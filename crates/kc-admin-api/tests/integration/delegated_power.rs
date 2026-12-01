use std::collections::{BTreeMap, BTreeSet};

use crate::common::{Harness, REALM, TENANT, admin_path, created_id};
use axum::http::StatusCode;
use kc_model::authz::{
    AdminPermission, ClientAccess, Grant, GroupReach, Policy, PolicyRule, RoleRequirement, Targets,
};
use kc_model::vocabulary::management::role;
use kc_model::{AdminPermissionId, PolicyId};
use serde_json::{Value, json};

const ALICE: &str = "alice";
const JANE: &str = "jane";
const ACME: &str = "acme";
const HELPDESK: &str = "helpdesk";
const CLIENT_MANAGERS: &str = "client-managers";
const PASSWORD: &str = "correct horse battery staple";
const SUPERIOR: &str = "error-superior";
const NOT_HELD: &str = "error-admin-role-not-held";

/// A realm admin, an admin holding `manage-users` only, and one holding `also` as well.
struct Fixture {
    harness: Harness,
    admin: String,
    manager: String,
    peer: String,
}

impl Fixture {
    async fn new(also: &str) -> Self {
        let harness = Harness::new().await;
        let admin = harness.admin().await;
        let manager = harness.token(TENANT, REALM, &[role::MANAGE_USERS]).await;
        let peer = harness
            .token(TENANT, REALM, &[role::MANAGE_USERS, also])
            .await;
        Self {
            harness,
            admin,
            manager,
            peer,
        }
    }

    async fn create(&self, path: &str, body: Value) -> String {
        created_id(&self.harness, &self.admin, path, body).await
    }

    async fn put(&self, token: &str, path: &str, body: Value) -> (StatusCode, Value) {
        let answer = self.harness.put(&admin_path(path), token, body).await;
        (answer.status, answer.body["code"].clone())
    }

    /// Stores a permission letting whoever `rule` selects manage every client.
    async fn client_managers(&self, name: &str, rule: PolicyRule) {
        let realm = self.harness.realm(TENANT, REALM).await.context();
        let tenant = self.harness.find_tenant(TENANT).await;
        let tx = self.harness.store.begin(tenant.context()).await.unwrap();
        let policy = Policy::new(PolicyId::generate(), realm, name.parse().unwrap(), rule);
        tx.policies().create(policy.clone()).await.unwrap();
        let grant = Grant::Clients {
            targets: Targets::All,
            access: BTreeSet::from([ClientAccess::Manage]),
        };
        tx.admin_permissions()
            .create(AdminPermission::new(
                AdminPermissionId::generate(),
                realm,
                name.parse().unwrap(),
                grant,
                [policy.id],
            ))
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
}

fn password() -> Value {
    json!({"password": PASSWORD, "temporary": false})
}

#[tokio::test]
async fn manage_users_admins_manage_no_organization_admins() {
    let fixture = Fixture::new(role::MANAGE_ORGANIZATIONS).await;
    let enabled = fixture
        .put(
            &fixture.admin,
            "",
            json!({"name": REALM, "organizationsEnabled": true}),
        )
        .await;
    assert_eq!(enabled.0, StatusCode::OK);
    let acme = fixture
        .create("/organizations", json!({"name": ACME, "alias": ACME}))
        .await;
    let alice = fixture.create("/users", json!({"username": ALICE})).await;
    let jane = fixture.create("/users", json!({"username": JANE})).await;
    for user in [&alice, &jane] {
        let (joined, _) = fixture
            .put(
                &fixture.admin,
                &format!("/organizations/{acme}/members/{user}"),
                Value::Null,
            )
            .await;
        assert_eq!(joined, StatusCode::NO_CONTENT);
    }
    let (appointed, _) = fixture
        .put(
            &fixture.admin,
            &format!("/organizations/{acme}/members/{alice}/administration"),
            json!({"access": "manage"}),
        )
        .await;
    assert_eq!(appointed, StatusCode::OK);

    let reset = format!("/users/{alice}/password");
    assert_eq!(
        fixture.put(&fixture.manager, &reset, password()).await,
        (StatusCode::FORBIDDEN, json!(SUPERIOR))
    );
    let deleted = fixture
        .harness
        .delete(&admin_path(&format!("/users/{alice}")), &fixture.manager)
        .await;
    assert_eq!(deleted.status, StatusCode::FORBIDDEN);
    let (plain_member, _) = fixture
        .put(
            &fixture.manager,
            &format!("/users/{jane}/password"),
            password(),
        )
        .await;
    assert_eq!(plain_member, StatusCode::NO_CONTENT);
    let (by_peer, _) = fixture.put(&fixture.peer, &reset, password()).await;
    assert_eq!(
        by_peer,
        StatusCode::NO_CONTENT,
        "manage-organizations covers the administration of any organization"
    );
}

#[tokio::test]
async fn manage_users_admins_manage_no_subjects_of_permissions_they_lack() {
    let fixture = Fixture::new(role::MANAGE_CLIENTS).await;
    let alice = fixture.create("/users", json!({"username": ALICE})).await;
    let jane = fixture.create("/users", json!({"username": JANE})).await;
    fixture
        .client_managers(
            CLIENT_MANAGERS,
            PolicyRule::Users(BTreeSet::from([alice.parse().unwrap()])),
        )
        .await;

    let reset = format!("/users/{alice}/password");
    assert_eq!(
        fixture.put(&fixture.manager, &reset, password()).await,
        (StatusCode::FORBIDDEN, json!(SUPERIOR))
    );
    let (other, _) = fixture
        .put(
            &fixture.manager,
            &format!("/users/{jane}/password"),
            password(),
        )
        .await;
    assert_eq!(other, StatusCode::NO_CONTENT);
    let (by_peer, _) = fixture.put(&fixture.peer, &reset, password()).await;
    assert_eq!(
        by_peer,
        StatusCode::NO_CONTENT,
        "manage-clients covers what the permission grants"
    );
}

#[tokio::test]
async fn roles_and_groups_named_by_admin_policies_are_handed_out_by_holders_of_their_power() {
    let fixture = Fixture::new(role::MANAGE_CLIENTS).await;
    let managers = fixture
        .create("/roles", json!({"name": CLIENT_MANAGERS}))
        .await;
    let helpdesk = fixture.create("/groups", json!({"name": HELPDESK})).await;
    let below = fixture
        .create(
            "/groups",
            json!({"name": CLIENT_MANAGERS, "parentId": helpdesk}),
        )
        .await;
    fixture
        .client_managers(
            CLIENT_MANAGERS,
            PolicyRule::Roles(BTreeMap::from([(
                managers.parse().unwrap(),
                RoleRequirement::Optional,
            )])),
        )
        .await;
    fixture
        .client_managers(
            HELPDESK,
            PolicyRule::Groups(BTreeMap::from([(
                helpdesk.parse().unwrap(),
                GroupReach::Subtree,
            )])),
        )
        .await;

    for (username, target) in [
        (JANE, format!("role-mappings/{managers}")),
        (ALICE, format!("groups/{helpdesk}")),
        (ACME, format!("groups/{below}")),
    ] {
        let user = fixture
            .create("/users", json!({"username": username}))
            .await;
        let path = format!("/users/{user}/{target}");
        assert_eq!(
            fixture.put(&fixture.manager, &path, json!({})).await,
            (StatusCode::FORBIDDEN, json!(NOT_HELD)),
            "{path}"
        );
        let (by_peer, _) = fixture.put(&fixture.peer, &path, json!({})).await;
        assert_eq!(by_peer, StatusCode::NO_CONTENT, "{path}");
    }
}
