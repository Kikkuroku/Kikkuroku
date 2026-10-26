use crate::common::{Harness, REALM, TENANT, admin_path, created_id};
use axum::http::StatusCode;
use kc_model::vocabulary::management::{self, role};
use serde_json::{Value, json};

const LEAD: &str = "lead";
const MEMBER: &str = "member";
const SECRET: &str = "secret";
const DELEGATE: &str = "delegate";
const ALICE: &str = "alice";
const PEER: &str = "peer";
const ORG: &str = "org";
const TEAM: &str = "team";
const SQUAD: &str = "squad";
const POD: &str = "pod";
const HIDDEN: &str = "hidden";
const OTHER: &str = "other";
const RENAMED: &str = "renamed";
const DELEGATES: &str = "delegates";
const SUBTREE: &str = "subtree";
const ORG_ONLY: &str = "org only";
const USERS: &str = "users";
const ROLE_NOT_SUPERVISED: &str = "error-role-not-supervised";
const UNSUPERVISED: &str = "error-unsupervised";
const NOT_HELD: &str = "error-admin-role-not-held";
const SUPERIOR: &str = "error-superior";

/// Groups `org` → `team` → `squad`, `org` → `hidden` and `other`; `lead` supervising `member`,
/// and `secret` mapped to `squad`; a delegate holding `lead` with a permission on the subtree of
/// `team`, view access to `org` itself and membership access to every user; `alice` holding
/// nothing and a peer holding `lead`.
struct Fixture {
    harness: Harness,
    realm_admin: String,
    delegate: String,
    member: String,
    secret: String,
    org: String,
    team: String,
    squad: String,
    hidden: String,
    other: String,
    alice: String,
    peer: String,
}

impl Fixture {
    async fn new() -> Self {
        let harness = Harness::new().await;
        let realm_admin = harness.admin().await;
        let create = |path: String, body: Value| {
            let (harness, realm_admin) = (&harness, &realm_admin);
            async move { created_id(harness, realm_admin, &path, body).await }
        };
        let named = |name: &str| json!({"name": name});
        let lead = create("/roles".into(), named(LEAD)).await;
        let member = create("/roles".into(), named(MEMBER)).await;
        let secret = create("/roles".into(), named(SECRET)).await;
        let org = create("/groups".into(), named(ORG)).await;
        let child =
            |parent: &str, name: &str| create(format!("/groups/{parent}/children"), named(name));
        let team = child(&org, TEAM).await;
        let hidden = child(&org, HIDDEN).await;
        let squad = child(&team, SQUAD).await;
        let other = create("/groups".into(), named(OTHER)).await;
        let user = |name: &str| create("/users".into(), json!({"username": name}));
        let delegate_id = user(DELEGATE).await;
        let alice = user(ALICE).await;
        let peer = user(PEER).await;
        let fixture = Self {
            delegate: harness
                .user_token(TENANT, REALM, delegate_id.parse().unwrap(), true)
                .await,
            harness,
            realm_admin,
            member,
            secret,
            org,
            team,
            squad,
            hidden,
            other,
            alice,
            peer,
        };
        for path in [
            format!("/roles/{lead}/supervised/{}", fixture.member),
            format!("/users/{delegate_id}/role-mappings/{lead}"),
            format!("/users/{}/role-mappings/{lead}", fixture.peer),
            format!("/groups/{}/role-mappings/{}", fixture.squad, fixture.secret),
        ] {
            assert_eq!(
                fixture.put(&fixture.realm_admin, &path, json!({})).await,
                NO_CONTENT
            );
        }
        let policy = created_id(
            &fixture.harness,
            &fixture.realm_admin,
            "/policies",
            json!({"name": DELEGATES, "rule": {"users": [delegate_id]}}),
        )
        .await;
        for (name, grant) in [
            (
                SUBTREE,
                json!({"groups": {"targets": {"subtrees": [fixture.team]},
                                  "access": ["view", "manage", "manage_membership",
                                             "view_members", "manage_members"]}}),
            ),
            (
                ORG_ONLY,
                json!({"groups": {"targets": {"only": [fixture.org]}, "access": ["view"]}}),
            ),
            (
                USERS,
                json!({"users": {"targets": "all", "access": ["manage_group_membership"]}}),
            ),
        ] {
            created_id(
                &fixture.harness,
                &fixture.realm_admin,
                "/permissions",
                json!({"name": name, "grant": grant, "policies": [policy]}),
            )
            .await;
        }
        fixture
    }

    async fn put(&self, token: &str, path: &str, body: Value) -> (StatusCode, Value) {
        answer(self.harness.put(&admin_path(path), token, body).await)
    }

    async fn delete(&self, token: &str, path: &str) -> (StatusCode, Value) {
        answer(self.harness.delete(&admin_path(path), token).await)
    }

    async fn status(&self, path: &str) -> StatusCode {
        self.harness
            .get(&admin_path(path), &self.delegate)
            .await
            .status
    }

    /// The status of the delegate moving `group` below `parent` (`None`: to the top level).
    async fn moved(&self, group: &str, name: &str, parent: Option<&str>) -> StatusCode {
        self.put(
            &self.delegate,
            &format!("/groups/{group}"),
            json!({"name": name, "parentId": parent}),
        )
        .await
        .0
    }

    /// The status and code of the delegate adding `user` to `group`.
    async fn join(&self, user: &str, group: &str) -> (StatusCode, Value) {
        self.put(
            &self.delegate,
            &format!("/users/{user}/groups/{group}"),
            json!({}),
        )
        .await
    }
}

const NO_CONTENT: (StatusCode, Value) = (StatusCode::NO_CONTENT, Value::Null);

fn answer(response: crate::common::Response) -> (StatusCode, Value) {
    let crate::common::Response {
        status, mut body, ..
    } = response;
    (status, body["code"].take())
}

fn refused(code: &str) -> (StatusCode, Value) {
    (StatusCode::FORBIDDEN, json!(code))
}

#[tokio::test]
async fn subtrees_reach_the_group_and_everything_below_it() {
    let fixture = Fixture::new().await;
    for (group, expected) in [
        (&fixture.team, StatusCode::OK),
        (&fixture.squad, StatusCode::OK),
        (&fixture.org, StatusCode::OK),
        (&fixture.hidden, StatusCode::FORBIDDEN),
        (&fixture.other, StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            fixture.status(&format!("/groups/{group}")).await,
            expected,
            "{group}"
        );
    }
    let renamed = fixture
        .put(
            &fixture.delegate,
            &format!("/groups/{}", fixture.squad),
            json!({"name": RENAMED, "parentId": fixture.team}),
        )
        .await;
    assert_eq!(renamed.0, StatusCode::OK, "{renamed:?}");
    let created = fixture
        .harness
        .post(
            &admin_path(&format!("/groups/{}/children", fixture.team)),
            &fixture.delegate,
            json!({"name": POD}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["parentId"], json!(fixture.team));
    let outside = fixture
        .harness
        .post(
            &admin_path(&format!("/groups/{}/children", fixture.org)),
            &fixture.delegate,
            json!({"name": POD}),
        )
        .await;
    assert_eq!(
        outside.status,
        StatusCode::FORBIDDEN,
        "viewing is not managing"
    );

    let children = fixture
        .harness
        .get(
            &admin_path(&format!("/groups/{}/children", fixture.org)),
            &fixture.delegate,
        )
        .await;
    assert_eq!(children.status, StatusCode::OK);
    let names: Vec<&str> = children.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|group| group["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [TEAM],
        "subgroups the delegate may not view are left out"
    );
}

#[tokio::test]
async fn moves_need_both_the_group_and_its_destination() {
    let fixture = Fixture::new().await;
    let pod = created_id(
        &fixture.harness,
        &fixture.delegate,
        &format!("/groups/{}/children", fixture.team),
        json!({"name": POD}),
    )
    .await;
    assert_eq!(
        fixture.moved(&pod, POD, Some(&fixture.other)).await,
        StatusCode::FORBIDDEN,
        "out of the subtree"
    );
    assert_eq!(
        fixture.moved(&pod, POD, None).await,
        StatusCode::FORBIDDEN,
        "to the top level"
    );
    assert_eq!(
        fixture
            .moved(&fixture.other, OTHER, Some(&fixture.team))
            .await,
        StatusCode::FORBIDDEN,
        "into the subtree from outside"
    );
    assert_eq!(
        fixture.moved(&pod, POD, Some(&fixture.squad)).await,
        StatusCode::FORBIDDEN,
        "below a group conferring a role the delegate does not supervise"
    );
    let inside = created_id(
        &fixture.harness,
        &fixture.delegate,
        &format!("/groups/{}/children", fixture.team),
        json!({"name": HIDDEN}),
    )
    .await;
    assert_eq!(
        fixture.moved(&pod, POD, Some(&inside)).await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn memberships_change_only_inside_and_within_supervision() {
    let fixture = Fixture::new().await;
    assert_eq!(
        fixture.join(&fixture.alice, &fixture.team).await,
        NO_CONTENT
    );
    assert_eq!(
        fixture.join(&fixture.alice, &fixture.other).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        fixture.join(&fixture.alice, &fixture.squad).await,
        refused(ROLE_NOT_SUPERVISED),
        "squad confers secret"
    );
    assert_eq!(
        fixture.join(&fixture.peer, &fixture.team).await,
        refused(UNSUPERVISED)
    );
    assert_eq!(
        fixture
            .delete(
                &fixture.delegate,
                &format!("/users/{}/groups/{}", fixture.alice, fixture.team)
            )
            .await,
        NO_CONTENT
    );
}

#[tokio::test]
async fn group_roles_and_deletions_stay_within_supervision() {
    let fixture = Fixture::new().await;
    let mapping = |group: &str, role: &str| format!("/groups/{group}/role-mappings/{role}");
    assert_eq!(
        fixture
            .put(
                &fixture.delegate,
                &mapping(&fixture.team, &fixture.member),
                json!({})
            )
            .await,
        NO_CONTENT
    );
    assert_eq!(
        fixture
            .put(
                &fixture.delegate,
                &mapping(&fixture.team, &fixture.secret),
                json!({})
            )
            .await,
        refused(ROLE_NOT_SUPERVISED)
    );
    assert_eq!(
        fixture
            .put(
                &fixture.delegate,
                &mapping(&fixture.other, &fixture.member),
                json!({})
            )
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        fixture
            .delete(&fixture.delegate, &mapping(&fixture.squad, &fixture.secret))
            .await,
        refused(ROLE_NOT_SUPERVISED)
    );
    assert_eq!(
        fixture
            .delete(&fixture.delegate, &format!("/groups/{}", fixture.squad))
            .await,
        refused(ROLE_NOT_SUPERVISED),
        "deleting takes the roles the subtree confers away"
    );
    assert_eq!(
        fixture
            .delete(&fixture.delegate, &format!("/groups/{}", fixture.org))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let pod = created_id(
        &fixture.harness,
        &fixture.delegate,
        &format!("/groups/{}/children", fixture.team),
        json!({"name": POD}),
    )
    .await;
    assert_eq!(
        fixture
            .delete(&fixture.delegate, &format!("/groups/{pod}"))
            .await,
        NO_CONTENT
    );
}

#[tokio::test]
async fn admin_roles_guard_group_deletions_and_superiors_memberships() {
    let fixture = Fixture::new().await;
    let manager = fixture
        .harness
        .token(TENANT, REALM, &[role::MANAGE_USERS])
        .await;
    let clients = fixture
        .harness
        .get(
            &admin_path(&format!("/clients?clientId={}", management::CLIENT_ID)),
            &fixture.realm_admin,
        )
        .await;
    let management = clients.body["items"][0]["id"].as_str().unwrap().to_owned();
    let roles = fixture
        .harness
        .get(
            &admin_path(&format!("/clients/{management}/roles")),
            &fixture.realm_admin,
        )
        .await;
    let realm_admin_role = roles.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|found| found["name"] == role::REALM_ADMIN)
        .and_then(|found| found["id"].as_str())
        .unwrap()
        .to_owned();
    for path in [
        format!("/groups/{}/role-mappings/{realm_admin_role}", fixture.other),
        format!("/users/{}/role-mappings/{realm_admin_role}", fixture.peer),
    ] {
        assert_eq!(
            fixture.put(&fixture.realm_admin, &path, json!({})).await,
            NO_CONTENT
        );
    }
    assert_eq!(
        fixture
            .delete(&manager, &format!("/groups/{}", fixture.other))
            .await,
        refused(NOT_HELD),
        "deleting the group would take realm-admin away from its members"
    );
    assert_eq!(
        fixture
            .put(
                &manager,
                &format!("/users/{}/groups/{}", fixture.peer, fixture.team),
                json!({})
            )
            .await,
        refused(SUPERIOR)
    );
    assert_eq!(
        fixture
            .delete(&fixture.realm_admin, &format!("/groups/{}", fixture.other))
            .await,
        NO_CONTENT
    );
}
