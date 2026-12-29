use crate::common::{Harness, REALM, TENANT, admin_path, created_id};
use axum::http::StatusCode;
use axum::http::header::WWW_AUTHENTICATE;
use kc_model::vocabulary::management;
use kc_model::{RoleContainer, SessionOrigin, TimeDelta, Timestamp, UserId, UserSession};
use serde_json::json;

const ADMIN_SETTINGS: &str = "/settings/admin";
const USERS: &str = "/users";
const STEP_UP_SECONDS: u64 = 300;
const CHALLENGE: &str = r#"Bearer error="insufficient_user_authentication", max_age="300""#;

/// A user of the realm holding `realm-admin`, with a token of a session that `age` changes; the
/// session is one a grant started until `age` says otherwise.
async fn administrator(
    harness: &Harness,
    admin: &str,
    username: &str,
    age: impl Fn(UserSession) -> UserSession,
) -> String {
    let id: UserId = created_id(harness, admin, USERS, json!({"username": username}))
        .await
        .parse()
        .unwrap();
    let token = harness.user_token(TENANT, REALM, id, true).await;
    let realm = harness.realm(TENANT, REALM).await.context();
    let tenant = harness.find_tenant(TENANT).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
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
            &management::role::REALM_ADMIN.parse().unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    tx.users().grant_role(realm, id, role.id).await.unwrap();
    for session in tx
        .user_sessions()
        .list_for_user(realm, id, Timestamp::now())
        .await
        .unwrap()
    {
        tx.user_sessions().update(age(session)).await.unwrap();
    }
    tx.commit().await.unwrap();
    token
}

#[tokio::test]
async fn changes_need_a_recent_login_when_the_realm_asks_for_one() {
    let harness = Harness::new().await;
    let service_account = harness.admin().await;
    let defaults = harness
        .get(&admin_path(ADMIN_SETTINGS), &service_account)
        .await;
    assert_eq!(defaults.body, json!({}));
    let set = harness
        .put(
            &admin_path(ADMIN_SETTINGS),
            &service_account,
            json!({"stepUp": {"reauthenticationSeconds": STEP_UP_SECONDS}}),
        )
        .await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.body);

    let recent = administrator(&harness, &service_account, "recent", |session| {
        UserSession {
            origin: SessionOrigin::Login,
            ..session
        }
    })
    .await;
    let created = harness
        .post(
            &admin_path(USERS),
            &recent,
            json!({"username": "by-recent"}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let stale = administrator(&harness, &service_account, "stale", |session| UserSession {
        origin: SessionOrigin::Login,
        authenticated_at: Timestamp::now() - TimeDelta::hours(1),
        ..session
    })
    .await;
    assert_eq!(
        harness.get(&admin_path(USERS), &stale).await.status,
        StatusCode::OK,
        "reading needs no step-up"
    );
    let refused = harness
        .post(&admin_path(USERS), &stale, json!({"username": "by-stale"}))
        .await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        refused
            .headers
            .get(WWW_AUTHENTICATE)
            .and_then(|value| value.to_str().ok()),
        Some(CHALLENGE)
    );

    let granted = administrator(&harness, &service_account, "granted", |session| session).await;
    let refused = harness
        .post(
            &admin_path(USERS),
            &granted,
            json!({"username": "by-grant"}),
        )
        .await;
    assert_eq!(
        refused.status,
        StatusCode::UNAUTHORIZED,
        "sessions grants started never step up"
    );

    let by_service_account = harness
        .post(
            &admin_path(USERS),
            &service_account,
            json!({"username": "by-service-account"}),
        )
        .await;
    assert_eq!(by_service_account.status, StatusCode::CREATED);
}

#[tokio::test]
async fn admin_step_ups_are_checked_and_need_realm_administrators() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let refused = harness
        .put(
            &admin_path(ADMIN_SETTINGS),
            &admin,
            json!({"stepUp": {"reauthenticationSeconds": 0, "level": "gold"}}),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        refused.fields(),
        ["stepUp.reauthenticationSeconds", "stepUp.level"]
    );

    let manager = harness
        .token(TENANT, REALM, &[management::role::MANAGE_REALM])
        .await;
    let forbidden = harness
        .put(
            &admin_path(ADMIN_SETTINGS),
            &manager,
            json!({"stepUp": {"reauthenticationSeconds": STEP_UP_SECONDS}}),
        )
        .await;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
    assert_eq!(harness.realm(TENANT, REALM).await.admin.step_up, None);
}
