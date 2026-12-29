use crate::common::{ADMIN_REALM, Harness, REALM, SYSTEM, TENANT, admin_path, created_id};
use axum::http::StatusCode;
use kc_model::vocabulary::management::role;
use kc_model::{SessionOrigin, TimeDelta, Timestamp, UserId, UserSession};
use serde_json::{Value, json};

const ME: &str = "/me";

fn roles(caller: &Value) -> Vec<&str> {
    caller["roles"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

#[tokio::test]
async fn operators_see_their_issuer_reach_and_roles() {
    let harness = Harness::new().await;
    let operator = harness
        .token(SYSTEM, ADMIN_REALM, &[role::REALM_ADMIN])
        .await;
    let caller = harness.get(&admin_path(ME), &operator).await;
    assert_eq!(caller.status, StatusCode::OK, "{}", caller.body);
    assert_eq!(
        caller.body["issuer"],
        json!({"tenant": SYSTEM, "realm": ADMIN_REALM})
    );
    assert_eq!(caller.body["reach"], "installation");
    assert_eq!(caller.body["user"]["serviceAccount"], true);
    assert!(
        caller.body["clientId"]
            .as_str()
            .is_some_and(|id| id.starts_with("admin-"))
    );
    let held = roles(&caller.body);
    for expected in [role::REALM_ADMIN, role::MANAGE_USERS, role::MANAGE_TENANTS] {
        assert!(held.contains(&expected), "{held:?}");
    }
    assert!(caller.body.get("stepUp").is_none());
    assert!(caller.body.get("authenticatedAt").is_none());
}

#[tokio::test]
async fn realm_admins_see_the_roles_they_hold_in_their_realm_only() {
    let harness = Harness::new().await;
    let viewer = harness.token(TENANT, REALM, &[role::VIEW_USERS]).await;
    let caller = harness.get(&admin_path(ME), &viewer).await;
    assert_eq!(caller.status, StatusCode::OK, "{}", caller.body);
    assert_eq!(
        caller.body["issuer"],
        json!({"tenant": TENANT, "realm": REALM})
    );
    assert_eq!(caller.body["reach"], "realm");
    assert_eq!(roles(&caller.body), [role::VIEW_USERS]);
    assert_eq!(caller.body["organizations"], json!([]));

    harness.add_realm(TENANT, "other").await;
    let elsewhere = harness
        .get(&format!("/t/{TENANT}/admin/v1/realms/other{ME}"), &viewer)
        .await;
    assert_eq!(elsewhere.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn organization_admins_see_the_organizations_they_administer() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let enabled = harness
        .put(
            &admin_path(""),
            &admin,
            json!({"name": REALM, "organizationsEnabled": true}),
        )
        .await;
    assert_eq!(enabled.status, StatusCode::OK);
    let organization = created_id(
        &harness,
        &admin,
        "/organizations",
        json!({"name": "Globex", "alias": "globex"}),
    )
    .await;
    let user = created_id(&harness, &admin, "/users", json!({"username": "alice"})).await;
    let member = format!("/organizations/{organization}/members/{user}");
    let joined = harness.put(&admin_path(&member), &admin, Value::Null).await;
    assert_eq!(joined.status, StatusCode::NO_CONTENT);
    let appointed = harness
        .put(
            &admin_path(&format!("{member}/administration")),
            &admin,
            json!({"access": "view"}),
        )
        .await;
    assert_eq!(appointed.status, StatusCode::OK, "{}", appointed.body);

    let id: UserId = user.parse().unwrap();
    let alice = harness.user_token(TENANT, REALM, id, true).await;
    let caller = harness.get(&admin_path(ME), &alice).await;
    assert_eq!(caller.status, StatusCode::OK, "{}", caller.body);
    assert_eq!(caller.body["user"]["username"], "alice");
    assert_eq!(caller.body["user"]["serviceAccount"], false);
    assert_eq!(roles(&caller.body), Vec::<&str>::new());
    assert_eq!(
        caller.body["organizations"],
        json!([{"id": organization, "name": "Globex", "access": "view"}])
    );
    assert!(caller.body["authenticatedAt"].as_str().is_some());
}

#[tokio::test]
async fn callers_learn_whether_their_session_meets_the_step_up() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let set = harness
        .put(
            &admin_path("/settings/admin"),
            &admin,
            json!({"stepUp": {"reauthenticationSeconds": 300}}),
        )
        .await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.body);
    let session = async |username: &str, age: TimeDelta| {
        let id: UserId = created_id(&harness, &admin, "/users", json!({"username": username}))
            .await
            .parse()
            .unwrap();
        let token = harness.user_token(TENANT, REALM, id, true).await;
        let realm = harness.realm(TENANT, REALM).await.context();
        let tx = harness.store.begin(realm.tenant()).await.unwrap();
        for session in tx
            .user_sessions()
            .list_for_user(realm, id, Timestamp::now())
            .await
            .unwrap()
        {
            let aged = UserSession {
                origin: SessionOrigin::Login,
                authenticated_at: Timestamp::now() - age,
                ..session
            };
            tx.user_sessions().update(aged).await.unwrap();
        }
        tx.commit().await.unwrap();
        harness.get(&admin_path(ME), &token).await.body
    };
    let recent = session("recent", TimeDelta::ZERO).await;
    assert_eq!(
        recent["stepUp"],
        json!({"reauthenticationSeconds": 300, "satisfied": true})
    );
    let stale = session("stale", TimeDelta::hours(1)).await;
    assert_eq!(stale["stepUp"]["satisfied"], false);

    let service_account = harness.get(&admin_path(ME), &admin).await;
    assert!(service_account.body.get("stepUp").is_none());
}
