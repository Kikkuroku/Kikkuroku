use std::collections::BTreeSet;

use crate::common::{Harness, REALM, TENANT, admin_path, created_id};
use axum::http::StatusCode;
use kc_model::authz::{
    AdminPermission, ClientAccess, Effect, Grant, GroupAccess, GroupTargets, Policy, PolicyRule,
    Targets, UserAccess,
};
use kc_model::vocabulary::management;
use kc_model::{AdminPermissionId, ClientId, GroupId, PolicyId, RoleContainer, UserId};
use serde_json::json;

const AUDITOR: &str = "auditor";
const ALICE: &str = "alice";
const BOB: &str = "bob";
const CAROL: &str = "carol";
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
    auditor_id: UserId,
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
            auditor_id,
            policy: policy.id,
        }
    }

    /// Grants the auditor the `realm-management` role `name`.
    async fn grant(&self, name: &str) {
        let realm = self.harness.realm(TENANT, REALM).await.context();
        let tenant = self.harness.find_tenant(TENANT).await;
        let tx = self.harness.store.begin(tenant.context()).await.unwrap();
        let management = tx
            .clients()
            .get_by_client_id(realm, &management::CLIENT_ID.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        let role = tx
            .roles()
            .get_by_name(
                realm,
                RoleContainer::Client(management.id),
                &name.parse().unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        tx.users()
            .grant_role(realm, self.auditor_id, role.id)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    /// The usernames a user query by `criteria` answers the auditor, and their count.
    async fn queried(&self, criteria: serde_json::Value) -> (Vec<String>, u64) {
        let page = self
            .harness
            .post(&admin_path("/users/query"), &self.auditor, criteria.clone())
            .await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        let count = self
            .harness
            .post(&admin_path("/users/query/count"), &self.auditor, criteria)
            .await;
        assert_eq!(count.status, StatusCode::OK, "{}", count.body);
        let names = page.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|user| user["username"].as_str().unwrap().to_owned())
            .collect();
        (names, count.body["count"].as_u64().unwrap())
    }

    /// Stores permissions granting `grants` to the auditor, each with its effect.
    async fn permit(&self, grants: Vec<(Grant, Effect)>) {
        for (index, (grant, effect)) in grants.into_iter().enumerate() {
            let name = format!("{PERMISSION}-{index}");
            self.permit_as(&name, grant, effect).await;
        }
    }

    async fn permit_as(&self, name: &str, grant: Grant, effect: Effect) {
        let realm = self.harness.realm(TENANT, REALM).await.context();
        let tenant = self.harness.find_tenant(TENANT).await;
        let tx = self.harness.store.begin(tenant.context()).await.unwrap();
        let permission = AdminPermission::new(
            AdminPermissionId::generate(),
            realm,
            name.parse().unwrap(),
            grant,
            [self.policy],
        )
        .with_effect(effect);
        tx.admin_permissions().create(permission).await.unwrap();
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
        targets,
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
                targets: GroupTargets::Only(BTreeSet::from([staff])),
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
                targets: Targets::Only(BTreeSet::from([web])),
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

#[tokio::test]
async fn user_queries_show_query_only_admins_the_users_they_may_view() {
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
    let alice = user(&fixture.harness, &fixture.admin, ALICE).await;
    let bob = user(&fixture.harness, &fixture.admin, BOB).await;
    user(&fixture.harness, &fixture.admin, CAROL).await;
    for member in [&alice, &bob] {
        let joined = fixture
            .harness
            .put(
                &admin_path(&format!("/users/{member}/groups/{staff}")),
                &fixture.admin,
                json!({}),
            )
            .await;
        assert!(joined.status.is_success(), "{}", joined.body);
    }
    let query = admin_path("/users/query");
    assert_eq!(
        fixture
            .harness
            .post(&query, &fixture.auditor, json!({}))
            .await
            .status,
        StatusCode::FORBIDDEN,
        "querying needs query-users"
    );
    fixture.grant(management::role::QUERY_USERS).await;
    assert_eq!(fixture.queried(json!({})).await, (vec![], 0));

    fixture
        .permit(vec![
            (
                Grant::Groups {
                    targets: GroupTargets::Only(BTreeSet::from([staff])),
                    access: BTreeSet::from([GroupAccess::ViewMembers]),
                },
                Effect::Permit,
            ),
            (
                users(
                    Targets::Only(BTreeSet::from([bob.parse().unwrap()])),
                    UserAccess::View,
                ),
                Effect::Deny,
            ),
        ])
        .await;
    assert_eq!(
        fixture.queried(json!({})).await,
        (vec![ALICE.to_owned()], 1)
    );

    fixture.grant(management::role::VIEW_USERS).await;
    let (everyone, count) = fixture.queried(json!({})).await;
    assert!(
        everyone.len() >= 4 && everyone.contains(&CAROL.to_owned()),
        "{everyone:?}"
    );
    assert_eq!(count, u64::try_from(everyone.len()).unwrap());
}

#[tokio::test]
async fn permission_checks_answer_as_the_operations_would() {
    let fixture = Fixture::new().await;
    let alice = user(&fixture.harness, &fixture.admin, ALICE).await;
    let bob = user(&fixture.harness, &fixture.admin, BOB).await;
    fixture
        .permit(vec![(
            users(
                Targets::Only(BTreeSet::from([alice.parse().unwrap()])),
                UserAccess::View,
            ),
            Effect::Permit,
        )])
        .await;
    let read = "GET /admin/v1/realms/{realm}/users/{user}";
    let checks = json!([
        {"operation": read, "target": {"user": alice}},
        {"operation": read, "target": {"user": bob}},
        {"operation": "put /admin/v1/realms/{realm}/users/{user}", "target": {"user": alice}},
        {"operation": read},
    ]);
    let checked = fixture
        .harness
        .post(&admin_path("/permission-checks"), &fixture.auditor, checks)
        .await;
    assert_eq!(checked.status, StatusCode::OK, "{}", checked.body);
    let forbidden = json!({"allowed": false, "status": 403, "kind": "forbidden"});
    assert_eq!(
        checked.body,
        json!([
            {"allowed": true},
            forbidden,
            forbidden,
            {"allowed": false, "status": 404, "kind": "not_found"},
        ])
    );
    assert_eq!(
        fixture.status(&format!("/users/{alice}")).await,
        StatusCode::OK
    );
    assert_eq!(
        fixture.status(&format!("/users/{bob}")).await,
        StatusCode::FORBIDDEN
    );

    let unknown = fixture
        .harness
        .post(
            &admin_path("/permission-checks"),
            &fixture.auditor,
            json!([{"operation": "GET /admin/v1/realms/{realm}/nowhere"}]),
        )
        .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST, "{}", unknown.body);
    let tenant_level = fixture
        .harness
        .post(
            &admin_path("/permission-checks"),
            &fixture.auditor,
            json!([{"operation": "GET /admin/v1/realms"}]),
        )
        .await;
    assert_eq!(tenant_level.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn evaluations_explain_which_permission_and_policy_decided() {
    let fixture = Fixture::new().await;
    let alice: UserId = user(&fixture.harness, &fixture.admin, ALICE)
        .await
        .parse()
        .unwrap();
    let carol: UserId = user(&fixture.harness, &fixture.admin, CAROL)
        .await
        .parse()
        .unwrap();
    fixture
        .permit(vec![
            (users(Targets::All, UserAccess::Manage), Effect::Permit),
            (
                users(Targets::Only(BTreeSet::from([alice])), UserAccess::Manage),
                Effect::Deny,
            ),
        ])
        .await;
    let evaluate = async |admin: UserId, target: UserId| {
        let answer = fixture
            .harness
            .post(
                &admin_path("/permissions/evaluations"),
                &fixture.admin,
                json!({
                    "admin": admin,
                    "access": {"type": "user", "user": target, "access": "manage"},
                }),
            )
            .await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        answer.body
    };
    let refused = evaluate(fixture.auditor_id, alice).await;
    assert_eq!(refused["decision"], "deny");
    assert_eq!(refused["roles"], json!([]));
    let summary: Vec<(&str, u64, bool, bool)> = refused["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|permission| {
            (
                permission["effect"].as_str().unwrap(),
                permission["level"].as_u64().unwrap(),
                permission["applies"].as_bool().unwrap(),
                permission["decided"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [("deny", 0, true, true), ("permit", 1, true, false)]
    );
    assert_eq!(
        refused["permissions"][0]["policies"],
        json!([{"id": fixture.policy, "name": SELECTS_AUDITOR, "decision": "permit"}])
    );
    assert_eq!(
        evaluate(fixture.auditor_id, carol).await["decision"],
        "permit"
    );

    let unselected = evaluate(carol, alice).await;
    assert!(unselected.get("decision").is_none(), "{unselected}");
    assert_eq!(unselected["permissions"][0]["applies"], false);
    assert_eq!(
        unselected["permissions"][0]["policies"][0]["decision"],
        "deny"
    );

    let viewer = fixture
        .harness
        .token(TENANT, REALM, &[management::role::VIEW_REALM])
        .await;
    let without_users = fixture
        .harness
        .post(
            &admin_path("/permissions/evaluations"),
            &viewer,
            json!({"admin": carol, "access": {"type": "user", "user": alice, "access": "view"}}),
        )
        .await;
    assert_eq!(without_users.status, StatusCode::FORBIDDEN);
}

fn groups(targets: GroupTargets) -> Grant {
    Grant::Groups {
        targets,
        access: BTreeSet::from([GroupAccess::View]),
    }
}

/// The paths the group listing answers the auditor, `query` added to its address.
async fn listed_paths(fixture: &Fixture, query: &str) -> Vec<String> {
    let page = fixture
        .harness
        .get(&admin_path(&format!("/groups{query}")), &fixture.auditor)
        .await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    page.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|group| group["path"].as_str().unwrap_or("-").to_owned())
        .collect()
}

#[tokio::test]
async fn group_listings_show_query_only_admins_the_topmost_groups_they_may_view() {
    let fixture = Fixture::new().await;
    let group = |name: &'static str, parent: Option<GroupId>| {
        let (harness, admin) = (&fixture.harness, &fixture.admin);
        async move {
            let body = json!({"name": name, "parentId": parent});
            let id = created_id(harness, admin, "/groups", body).await;
            id.parse::<GroupId>().unwrap()
        }
    };
    let customers = group("customers", None).await;
    let eu = group("eu", Some(customers)).await;
    let poland = group("poland", Some(eu)).await;
    let krakow = group("krakow", Some(poland)).await;
    group("us", Some(customers)).await;
    group("internal", None).await;

    assert_eq!(
        fixture.status("/groups").await,
        StatusCode::FORBIDDEN,
        "listing needs query-groups"
    );
    fixture.grant(management::role::QUERY_GROUPS).await;
    assert_eq!(listed_paths(&fixture, "").await, Vec::<String>::new());

    let only = |id: GroupId| BTreeSet::from([id]);
    fixture
        .permit(vec![
            (groups(GroupTargets::Subtrees(only(eu))), Effect::Permit),
            (groups(GroupTargets::Only(only(poland))), Effect::Deny),
        ])
        .await;
    assert_eq!(
        listed_paths(&fixture, "").await,
        ["/customers/eu", "/customers/eu/poland/krakow"],
        "below a hidden group, the groups the subtree still covers"
    );
    assert_eq!(
        listed_paths(&fixture, "?search=KRA").await,
        ["/customers/eu/poland/krakow"]
    );
    assert_eq!(listed_paths(&fixture, "?max=1").await, ["/customers/eu"]);
    for (id, expected) in [
        (eu, StatusCode::OK),
        (krakow, StatusCode::OK),
        (poland, StatusCode::FORBIDDEN),
        (customers, StatusCode::FORBIDDEN),
    ] {
        assert_eq!(fixture.status(&format!("/groups/{id}")).await, expected);
    }

    fixture.grant(management::role::VIEW_USERS).await;
    assert_eq!(
        listed_paths(&fixture, "").await,
        ["-", "-"],
        "every top-level group, as before"
    );
}

#[tokio::test]
async fn group_listings_follow_permissions_on_every_group() {
    let fixture = Fixture::new().await;
    let create = |body: serde_json::Value| {
        let (harness, admin) = (&fixture.harness, &fixture.admin);
        async move { created_id(harness, admin, "/groups", body).await }
    };
    let hidden = create(json!({"name": "hidden"})).await;
    create(json!({"name": "below", "parentId": hidden})).await;
    create(json!({"name": "open"})).await;
    fixture.grant(management::role::QUERY_GROUPS).await;
    let named = BTreeSet::from([hidden.parse().unwrap()]);
    fixture
        .permit_as("all", groups(GroupTargets::All), Effect::Permit)
        .await;
    assert_eq!(listed_paths(&fixture, "").await, ["/hidden", "/open"]);
    fixture
        .permit_as("only", groups(GroupTargets::Only(named)), Effect::Deny)
        .await;
    assert_eq!(listed_paths(&fixture, "").await, ["/hidden/below", "/open"]);
}
