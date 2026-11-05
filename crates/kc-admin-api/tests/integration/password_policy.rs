use axum::http::StatusCode;
use kc_model::vocabulary::management;
use serde_json::{Value, json};

use crate::common::{Harness, REALM, TENANT, admin_path};

const VALIDATE: &str = "/settings/password-policy/validate";

async fn with_policy(harness: &Harness, admin: &str) {
    let set = harness
        .put(
            &admin_path("/settings/password-policy"),
            admin,
            json!({"minLength": 10, "notUsername": true, "notEmail": true, "history": 3}),
        )
        .await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.body);
}

fn codes(verdict: &Value) -> Vec<&str> {
    verdict["violations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|violation| violation["code"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn passwords_are_checked_for_a_login_or_for_nobody() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    with_policy(&harness, &admin).await;

    let login = harness
        .post(
            &admin_path(VALIDATE),
            &admin,
            json!({"password": "x-john-x", "username": "john"}),
        )
        .await;
    assert_eq!(login.status, StatusCode::OK, "{}", login.body);
    assert_eq!(
        codes(&login.body),
        [
            "invalidPasswordMinLengthMessage",
            "invalidPasswordNotUsernameMessage"
        ]
    );
    assert_eq!(
        login.body["unchecked"],
        json!(["notEmail", "passwordHistory"])
    );

    let nobody = harness
        .post(
            &admin_path(VALIDATE),
            &admin,
            json!({"password": "long enough john", "username": "  "}),
        )
        .await;
    assert_eq!(
        nobody.body,
        json!({"violations": [], "unchecked": ["notUsername", "notEmail", "passwordHistory"]})
    );

    let empty = harness
        .post(&admin_path(VALIDATE), &admin, json!({"password": ""}))
        .await;
    assert_eq!(codes(&empty.body)[0], "missingPasswordMessage");
}

#[tokio::test]
async fn checking_for_a_login_needs_the_right_to_query_users() {
    let harness = Harness::new().await;
    let check = json!({"password": "whatever", "username": "john"});
    let querying = harness
        .token(TENANT, REALM, &[management::role::QUERY_USERS])
        .await;
    let answered = harness
        .post(&admin_path(VALIDATE), &querying, check.clone())
        .await;
    assert_eq!(answered.status, StatusCode::OK, "{}", answered.body);

    let clients = harness
        .token(TENANT, REALM, &[management::role::VIEW_CLIENTS])
        .await;
    let refused = harness.post(&admin_path(VALIDATE), &clients, check).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn account_checks_name_the_rules_they_leave_undecided() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    with_policy(&harness, &admin).await;
    let created = harness
        .post(&admin_path("/users"), &admin, json!({"username": "jane"}))
        .await;
    let jane = created.body["id"].as_str().unwrap();
    let checked = harness
        .post(
            &admin_path(&format!("/users/{jane}/password/validate")),
            &admin,
            json!({"password": "correct horse battery"}),
        )
        .await;
    assert_eq!(
        checked.body,
        json!({"violations": [], "unchecked": ["notEmail", "passwordHistory"]}),
        "jane has no e-mail address, and the history is only checked when set"
    );
}
