mod common;

use axum::http::StatusCode;
use common::{Harness, REALM, TENANT, admin_path, created_id};
use kc_model::vocabulary::management::{self, role};
use serde_json::{Value, json};

const LEAD: &str = "lead";
const MEMBER: &str = "member";
const INTERN: &str = "intern";
const DIRECTOR: &str = "director";
const LEADER: &str = "leader";
const ALICE: &str = "alice";
const IVAN: &str = "ivan";
const PEER: &str = "peer";
const BOSS: &str = "boss";
const PLAIN: &str = "plain";
const BOARD: &str = "board";
const DELEGATES: &str = "delegates";
const DELEGATED: &str = "delegated";
const APP: &str = "app";
const GUEST: &str = "guest";
const ROLE_NOT_SUPERVISED: &str = "error-role-not-supervised";
const UNSUPERVISED: &str = "error-unsupervised";
const REDIRECT_URI: &str = "https://app.example.com/cb";

/// Realm roles `lead` → `member` → `intern` (each supervising the next) and an unsupervised
/// `director`; a leader holding `lead` whom a permission lets view, manage and map the roles of
/// every user; users holding each role, one in a group carrying `director`, and one holding
/// nothing.
struct Fixture {
    harness: Harness,
    realm_admin: String,
    leader: String,
    leader_id: String,
    lead: String,
    member: String,
    intern: String,
    director: String,
    alice: String,
    ivan: String,
    peer: String,
    boss: String,
    plain: String,
    board_member: String,
}

impl Fixture {
    async fn new() -> Self {
        let harness = Harness::new().await;
        let realm_admin = harness.admin().await;
        let create = |path: &'static str, body: Value| {
            let (harness, realm_admin) = (&harness, &realm_admin);
            async move { created_id(harness, realm_admin, path, body).await }
        };
        let lead = create("/roles", json!({"name": LEAD})).await;
        let member = create("/roles", json!({"name": MEMBER})).await;
        let intern = create("/roles", json!({"name": INTERN})).await;
        let director = create("/roles", json!({"name": DIRECTOR})).await;
        let user = |name: &'static str| create("/users", json!({"username": name}));
        let (leader_id, alice, ivan, peer, boss, plain, board_member) = (
            user(LEADER).await,
            user(ALICE).await,
            user(IVAN).await,
            user(PEER).await,
            user(BOSS).await,
            user(PLAIN).await,
            user(DELEGATED).await,
        );
        let board = create("/groups", json!({"name": BOARD})).await;
        let fixture = Self {
            leader: harness
                .user_token(TENANT, REALM, leader_id.parse().unwrap(), true)
                .await,
            harness,
            realm_admin,
            leader_id,
            lead,
            member,
            intern,
            director,
            alice,
            ivan,
            peer,
            boss,
            plain,
            board_member,
        };
        let by_admin = |path: String| fixture.put(&fixture.realm_admin, path);
        for (supervisor, supervised) in [
            (&fixture.lead, &fixture.member),
            (&fixture.member, &fixture.intern),
        ] {
            assert_eq!(
                by_admin(format!("/roles/{supervisor}/supervised/{supervised}")).await,
                (StatusCode::NO_CONTENT, Value::Null)
            );
        }
        for (holder, role) in [
            (&fixture.leader_id, &fixture.lead),
            (&fixture.alice, &fixture.member),
            (&fixture.ivan, &fixture.intern),
            (&fixture.peer, &fixture.lead),
            (&fixture.boss, &fixture.director),
        ] {
            assert_eq!(
                by_admin(format!("/users/{holder}/role-mappings/{role}")).await,
                (StatusCode::NO_CONTENT, Value::Null)
            );
        }
        assert!(
            by_admin(format!(
                "/groups/{board}/role-mappings/{}",
                fixture.director
            ))
            .await
            .0
            .is_success()
        );
        assert!(
            by_admin(format!("/users/{}/groups/{board}", fixture.board_member))
                .await
                .0
                .is_success()
        );
        let policy = created_id(
            &fixture.harness,
            &fixture.realm_admin,
            "/policies",
            json!({"name": DELEGATES, "rule": {"users": [fixture.leader_id]}}),
        )
        .await;
        created_id(
            &fixture.harness,
            &fixture.realm_admin,
            "/permissions",
            json!({
                "name": DELEGATED,
                "grant": {"users": {"targets": "all",
                                    "access": ["view", "manage", "map_roles"]}},
                "policies": [policy],
            }),
        )
        .await;
        fixture
    }

    /// The status and error code of a PUT by `token`.
    async fn put(&self, token: &str, path: String) -> (StatusCode, Value) {
        let answer = self.harness.put(&admin_path(&path), token, json!({})).await;
        (answer.status, answer.body["code"].clone())
    }

    async fn status(&self, token: &str, path: &str) -> StatusCode {
        self.harness.get(&admin_path(path), token).await.status
    }

    /// The status and error code of the leader granting `role` to `user`.
    async fn grant(&self, user: &str, role: &str) -> (StatusCode, Value) {
        self.put(&self.leader, format!("/users/{user}/role-mappings/{role}"))
            .await
    }

    /// The status and error code of the leader revoking `role` from `user`.
    async fn revoke(&self, user: &str, role: &str) -> (StatusCode, Value) {
        let answer = self
            .harness
            .delete(
                &admin_path(&format!("/users/{user}/role-mappings/{role}")),
                &self.leader,
            )
            .await;
        (answer.status, answer.body["code"].clone())
    }

    /// The id of the `realm-management` role `name`.
    async fn management_role(&self, name: &str) -> String {
        let clients = self
            .harness
            .get(
                &admin_path(&format!("/clients?clientId={}", management::CLIENT_ID)),
                &self.realm_admin,
            )
            .await;
        let client = clients.body["items"][0]["id"].as_str().unwrap().to_owned();
        let roles = self
            .harness
            .get(
                &admin_path(&format!("/clients/{client}/roles")),
                &self.realm_admin,
            )
            .await;
        roles.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|role| role["name"] == name)
            .and_then(|role| role["id"].as_str())
            .unwrap()
            .to_owned()
    }
}

const NO_CONTENT: (StatusCode, Value) = (StatusCode::NO_CONTENT, Value::Null);

fn refused(code: &str) -> (StatusCode, Value) {
    (StatusCode::FORBIDDEN, json!(code))
}

#[tokio::test]
async fn delegated_admins_hand_out_only_the_roles_they_supervise() {
    let fixture = Fixture::new().await;
    assert_eq!(
        fixture.grant(&fixture.plain, &fixture.member).await,
        NO_CONTENT
    );
    assert_eq!(
        fixture.grant(&fixture.plain, &fixture.intern).await,
        NO_CONTENT,
        "supervision is transitive"
    );
    assert_eq!(
        fixture.grant(&fixture.plain, &fixture.lead).await,
        refused(ROLE_NOT_SUPERVISED),
        "holding a role does not mean supervising it"
    );
    assert_eq!(
        fixture.grant(&fixture.plain, &fixture.director).await,
        refused(ROLE_NOT_SUPERVISED)
    );
    assert_eq!(
        fixture.revoke(&fixture.alice, &fixture.member).await,
        NO_CONTENT
    );
    assert_eq!(
        fixture.revoke(&fixture.plain, &fixture.intern).await,
        NO_CONTENT
    );
}

#[tokio::test]
async fn delegated_admins_act_only_on_users_whose_roles_they_supervise() {
    let fixture = Fixture::new().await;
    for supervised in [&fixture.alice, &fixture.ivan, &fixture.plain] {
        assert_eq!(
            fixture
                .status(&fixture.leader, &format!("/users/{supervised}"))
                .await,
            StatusCode::OK
        );
    }
    for (other, why) in [
        (&fixture.peer, "peers"),
        (&fixture.boss, "superiors"),
        (&fixture.board_member, "roles through groups"),
        (&fixture.leader_id, "themselves"),
    ] {
        let read = fixture
            .harness
            .get(&admin_path(&format!("/users/{other}")), &fixture.leader)
            .await;
        assert_eq!(
            (read.status, read.body["code"].clone()),
            refused(UNSUPERVISED),
            "{why}"
        );
        assert_eq!(
            fixture.grant(other, &fixture.member).await,
            refused(UNSUPERVISED),
            "{why}"
        );
    }
    let deleted = fixture
        .harness
        .delete(
            &admin_path(&format!("/users/{}", fixture.ivan)),
            &fixture.leader,
        )
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.body);
}

#[tokio::test]
async fn admins_with_roles_are_not_bound_by_supervision() {
    let fixture = Fixture::new().await;
    let manager = fixture
        .harness
        .token(TENANT, REALM, &[role::MANAGE_USERS])
        .await;
    assert_eq!(
        fixture
            .put(
                &manager,
                format!(
                    "/users/{}/role-mappings/{}",
                    fixture.plain, fixture.director
                )
            )
            .await,
        NO_CONTENT
    );
    assert_eq!(
        fixture
            .status(&manager, &format!("/users/{}", fixture.peer))
            .await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn user_queries_show_delegated_admins_only_the_users_they_supervise() {
    let fixture = Fixture::new().await;
    let query_users = fixture.management_role(role::QUERY_USERS).await;
    assert_eq!(
        fixture
            .put(
                &fixture.realm_admin,
                format!("/users/{}/role-mappings/{query_users}", fixture.leader_id)
            )
            .await,
        NO_CONTENT
    );
    let page = fixture
        .harness
        .post(&admin_path("/users/query"), &fixture.leader, json!({}))
        .await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let names: Vec<&str> = page.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|user| user["username"].as_str().unwrap())
        .collect();
    assert_eq!(names, [ALICE, IVAN, PLAIN]);
    let count = fixture
        .harness
        .post(
            &admin_path("/users/query/count"),
            &fixture.leader,
            json!({}),
        )
        .await;
    assert_eq!(count.body["count"], json!(names.len()));
}

#[tokio::test]
async fn only_realm_admins_change_supervision() {
    let fixture = Fixture::new().await;
    let supervised = |role: &str| format!("/roles/{role}/supervised");
    let lead_director = format!("{}/{}", supervised(&fixture.lead), fixture.director);
    let realm_manager = fixture
        .harness
        .token(TENANT, REALM, &[role::MANAGE_REALM, role::MANAGE_USERS])
        .await;
    assert_eq!(
        fixture.put(&realm_manager, lead_director.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        fixture
            .harness
            .delete(&admin_path(&lead_director), &realm_manager)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        fixture
            .put(&fixture.realm_admin, lead_director.clone())
            .await,
        NO_CONTENT
    );
    let listed = fixture
        .harness
        .get(&admin_path(&supervised(&fixture.lead)), &realm_manager)
        .await;
    assert_eq!(listed.status, StatusCode::OK);
    let names: Vec<&str> = listed
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|role| role["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, [DIRECTOR, MEMBER]);
    assert_eq!(
        fixture
            .status(&fixture.leader, &format!("/users/{}", fixture.boss))
            .await,
        StatusCode::OK,
        "supervising takes effect at once"
    );

    let removed = |token: &str| {
        let (harness, path) = (&fixture.harness, admin_path(&lead_director));
        let token = token.to_owned();
        async move { harness.delete(&path, &token).await.status }
    };
    assert_eq!(removed(&fixture.realm_admin).await, StatusCode::NO_CONTENT);
    assert_eq!(removed(&fixture.realm_admin).await, StatusCode::NOT_FOUND);

    let client = created_id(
        &fixture.harness,
        &fixture.realm_admin,
        "/clients",
        json!({"clientId": APP, "oidc": {"redirectUris": [REDIRECT_URI]}}),
    )
    .await;
    let guest = created_id(
        &fixture.harness,
        &fixture.realm_admin,
        &format!("/clients/{client}/roles"),
        json!({"name": GUEST}),
    )
    .await;
    assert_eq!(
        fixture
            .put(
                &fixture.realm_admin,
                format!(
                    "/clients/{client}/roles/{guest}/supervised/{}",
                    fixture.member
                )
            )
            .await,
        NO_CONTENT,
        "client roles supervise as well"
    );
    assert_eq!(
        fixture
            .put(
                &fixture.realm_admin,
                format!("{}/{guest}", supervised(&fixture.lead))
            )
            .await,
        NO_CONTENT
    );
    assert_eq!(fixture.grant(&fixture.plain, &guest).await, NO_CONTENT);
}
