use crate::common::{Harness, REALM, TENANT, admin_path, created_id};
use axum::http::StatusCode;
use kc_model::vocabulary::management::{self, role};
use serde_json::{Value, json};

const SUPPORT: &str = "support";
const BOSS: &str = "boss";
const JANE: &str = "jane";
const ADMINS: &str = "admins";
const STAFF: &str = "staff";
const PASSWORD: &str = "correct horse battery staple";
const NOT_HELD: &str = "error-admin-role-not-held";
const SUPERIOR: &str = "error-superior";
const REALM_ADMIN_ONLY: &str = "error-realm-admin-only";

/// A realm admin, the ids of the `realm-admin` and `manage-users` roles, and an admin holding
/// `manage-users` and `manage-realm` only.
struct Fixture {
    harness: Harness,
    realm_admin: String,
    manager: String,
    realm_admin_role: String,
    manage_users_role: String,
}

impl Fixture {
    async fn new() -> Self {
        let harness = Harness::new().await;
        let realm_admin = harness.admin().await;
        let clients = harness
            .get(
                &admin_path(&format!("/clients?clientId={}", management::CLIENT_ID)),
                &realm_admin,
            )
            .await;
        let management = clients.body["items"][0]["id"].as_str().unwrap().to_owned();
        let roles = harness
            .get(
                &admin_path(&format!("/clients/{management}/roles")),
                &realm_admin,
            )
            .await;
        let role_id = |name: &str| {
            roles.body["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|role| role["name"] == name)
                .and_then(|role| role["id"].as_str())
                .unwrap()
                .to_owned()
        };
        let realm_admin_role = role_id(role::REALM_ADMIN);
        let manage_users_role = role_id(role::MANAGE_USERS);
        let manager = harness
            .token(TENANT, REALM, &[role::MANAGE_USERS, role::MANAGE_REALM])
            .await;
        Self {
            harness,
            realm_admin,
            manager,
            realm_admin_role,
            manage_users_role,
        }
    }

    async fn create(&self, path: &str, body: Value) -> String {
        created_id(&self.harness, &self.realm_admin, path, body).await
    }

    async fn put(&self, token: &str, path: &str, body: Value) -> (StatusCode, Value) {
        let answer = self.harness.put(&admin_path(path), token, body).await;
        (answer.status, answer.body["code"].clone())
    }
}

#[tokio::test]
async fn admin_roles_are_handed_out_only_by_their_holders() {
    let fixture = Fixture::new().await;
    let jane = fixture.create("/users", json!({"username": JANE})).await;
    let grant = |role: &str| format!("/users/{jane}/role-mappings/{role}");

    assert_eq!(
        fixture
            .put(
                &fixture.manager,
                &grant(&fixture.realm_admin_role),
                json!({})
            )
            .await,
        (StatusCode::FORBIDDEN, json!(NOT_HELD))
    );
    let (held, _) = fixture
        .put(
            &fixture.manager,
            &grant(&fixture.manage_users_role),
            json!({}),
        )
        .await;
    assert_eq!(
        held,
        StatusCode::NO_CONTENT,
        "roles the admin holds may be handed out"
    );

    let support = fixture.create("/roles", json!({"name": SUPPORT})).await;
    let (composed, _) = fixture
        .put(
            &fixture.realm_admin,
            &format!("/roles/{support}/composites/{}", fixture.realm_admin_role),
            json!({}),
        )
        .await;
    assert_eq!(composed, StatusCode::NO_CONTENT);
    assert_eq!(
        fixture
            .put(&fixture.manager, &grant(&support), json!({}))
            .await,
        (StatusCode::FORBIDDEN, json!(NOT_HELD)),
        "nor through composites"
    );
    let ordinary = fixture.create("/roles", json!({"name": STAFF})).await;
    assert_eq!(
        fixture
            .put(
                &fixture.manager,
                &format!("/roles/{ordinary}/composites/{}", fixture.realm_admin_role),
                json!({}),
            )
            .await,
        (StatusCode::FORBIDDEN, json!(NOT_HELD)),
        "nor by making them composites"
    );
    let (by_realm_admin, _) = fixture
        .put(
            &fixture.realm_admin,
            &grant(&fixture.realm_admin_role),
            json!({}),
        )
        .await;
    assert_eq!(by_realm_admin, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn groups_carrying_admin_roles_are_guarded() {
    let fixture = Fixture::new().await;
    let jane = fixture.create("/users", json!({"username": JANE})).await;
    let admins = fixture.create("/groups", json!({"name": ADMINS})).await;
    let staff = fixture.create("/groups", json!({"name": STAFF})).await;
    let mapping = format!(
        "/groups/{admins}/role-mappings/{}",
        fixture.realm_admin_role
    );
    assert_eq!(
        fixture.put(&fixture.manager, &mapping, json!({})).await,
        (StatusCode::FORBIDDEN, json!(NOT_HELD))
    );
    let (mapped, _) = fixture.put(&fixture.realm_admin, &mapping, json!({})).await;
    assert_eq!(mapped, StatusCode::NO_CONTENT);

    assert_eq!(
        fixture
            .put(
                &fixture.manager,
                &format!("/users/{jane}/groups/{admins}"),
                json!({})
            )
            .await,
        (StatusCode::FORBIDDEN, json!(NOT_HELD)),
        "joining a group hands out its roles"
    );
    assert_eq!(
        fixture
            .put(
                &fixture.manager,
                &format!("/groups/{staff}"),
                json!({"name": STAFF, "parentId": admins}),
            )
            .await,
        (StatusCode::FORBIDDEN, json!(NOT_HELD)),
        "moving a group below one hands out its roles"
    );
    assert_eq!(
        fixture
            .put(
                &fixture.manager,
                "/settings/default-groups",
                json!({"groups": [admins]}),
            )
            .await,
        (StatusCode::FORBIDDEN, json!(NOT_HELD)),
        "new users join default groups"
    );
    let (joined, _) = fixture
        .put(
            &fixture.manager,
            &format!("/users/{jane}/groups/{staff}"),
            json!({}),
        )
        .await;
    assert_eq!(joined, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn admins_manage_no_users_holding_admin_roles_they_lack() {
    let fixture = Fixture::new().await;
    let boss = fixture.create("/users", json!({"username": BOSS})).await;
    let (granted, _) = fixture
        .put(
            &fixture.realm_admin,
            &format!("/users/{boss}/role-mappings/{}", fixture.realm_admin_role),
            json!({}),
        )
        .await;
    assert_eq!(granted, StatusCode::NO_CONTENT);
    let jane = fixture.create("/users", json!({"username": JANE})).await;

    let password = json!({"password": PASSWORD, "temporary": false});
    assert_eq!(
        fixture
            .put(
                &fixture.manager,
                &format!("/users/{boss}/password"),
                password.clone()
            )
            .await,
        (StatusCode::FORBIDDEN, json!(SUPERIOR))
    );
    assert_eq!(
        fixture
            .put(
                &fixture.manager,
                &format!("/users/{boss}"),
                json!({"username": BOSS})
            )
            .await,
        (StatusCode::FORBIDDEN, json!(SUPERIOR))
    );
    let deleted = fixture
        .harness
        .delete(&admin_path(&format!("/users/{boss}")), &fixture.manager)
        .await;
    assert_eq!(deleted.status, StatusCode::FORBIDDEN);
    assert_eq!(
        fixture
            .harness
            .get(&admin_path(&format!("/users/{boss}")), &fixture.manager)
            .await
            .status,
        StatusCode::OK,
        "viewing is not managing"
    );
    let (reset, _) = fixture
        .put(
            &fixture.manager,
            &format!("/users/{jane}/password"),
            password,
        )
        .await;
    assert_eq!(reset, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn imports_into_existing_realms_need_realm_admins() {
    let fixture = Fixture::new().await;
    let imported = fixture
        .harness
        .post(
            &admin_path("/imports"),
            &fixture.manager,
            json!({"realm": {"name": REALM}}),
        )
        .await;
    assert_eq!(imported.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn permission_checks_report_the_guards_refusals() {
    let fixture = Fixture::new().await;
    let boss = fixture.create("/users", json!({"username": BOSS})).await;
    let jane = fixture.create("/users", json!({"username": JANE})).await;
    let (granted, _) = fixture
        .put(
            &fixture.realm_admin,
            &format!("/users/{boss}/role-mappings/{}", fixture.realm_admin_role),
            Value::Null,
        )
        .await;
    assert_eq!(granted, StatusCode::NO_CONTENT);
    let update = |user: &str| json!({"operation": "PUT /admin/v1/realms/{realm}/users/{user}", "target": {"user": user}});
    let checked = fixture
        .harness
        .post(
            &admin_path("/permission-checks"),
            &fixture.manager,
            json!([update(&jane), update(&boss)]),
        )
        .await;
    assert_eq!(checked.status, StatusCode::OK, "{}", checked.body);
    assert_eq!(
        checked.body,
        json!([
            {"allowed": true},
            {"allowed": false, "status": 403, "kind": "forbidden", "code": SUPERIOR},
        ])
    );
    let (status, code) = fixture
        .put(
            &fixture.manager,
            &format!("/users/{boss}"),
            json!({"username": BOSS, "firstName": "Big"}),
        )
        .await;
    assert_eq!((status, code), (StatusCode::FORBIDDEN, json!(SUPERIOR)));
}

#[tokio::test]
async fn only_realm_admins_change_what_protected_roles_contain() {
    let fixture = Fixture::new().await;
    let staff = fixture.create("/roles", json!({"name": STAFF})).await;
    let clients = fixture
        .harness
        .get(
            &admin_path(&format!("/clients?clientId={}", management::CLIENT_ID)),
            &fixture.realm_admin,
        )
        .await;
    let management = clients.body["items"][0]["id"].as_str().unwrap();
    let client_manager = fixture
        .harness
        .token(TENANT, REALM, &[role::MANAGE_CLIENTS])
        .await;
    let composite = format!(
        "/clients/{management}/roles/{}/composites/{staff}",
        fixture.manage_users_role
    );
    assert_eq!(
        fixture.put(&client_manager, &composite, json!({})).await,
        (StatusCode::FORBIDDEN, json!(REALM_ADMIN_ONLY))
    );
    let (added, _) = fixture
        .put(&fixture.realm_admin, &composite, json!({}))
        .await;
    assert_eq!(added, StatusCode::NO_CONTENT);
    let removed = fixture
        .harness
        .delete(&admin_path(&composite), &client_manager)
        .await;
    assert_eq!(removed.status, StatusCode::FORBIDDEN, "{}", removed.body);
    assert_eq!(removed.body["code"], REALM_ADMIN_ONLY);
}
