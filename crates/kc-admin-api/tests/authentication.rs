mod common;

use axum::http::StatusCode;
use common::{Harness, REALM, TENANT, admin_path};
use kc_model::vocabulary::management;
use serde_json::{Value, json};

fn flows(suffix: &str) -> String {
    admin_path(&format!("/authentication/flows{suffix}"))
}

fn id_of(listed: &Value, alias: &str) -> String {
    listed
        .as_array()
        .unwrap()
        .iter()
        .find(|flow| flow["alias"] == alias)
        .and_then(|flow| flow["id"].as_str())
        .unwrap()
        .to_owned()
}

fn second_factor() -> Value {
    json!({
        "alias": "two-factor",
        "description": "Password, then OTP when configured",
        "steps": [
            {"type": "authenticator", "requirement": "alternative", "provider": "auth-cookie"},
            {"type": "sub_flow", "requirement": "alternative", "name": "forms", "steps": [
                {"type": "authenticator", "requirement": "required", "provider": "auth-username-password-form"},
                {"type": "sub_flow", "requirement": "conditional", "name": "otp", "steps": [
                    {"type": "authenticator", "requirement": "required", "provider": "conditional-user-configured"},
                    {"type": "authenticator", "requirement": "required", "provider": "auth-otp-form"},
                ]},
            ]},
        ],
    })
}

#[tokio::test]
async fn flows_are_created_checked_and_replaced_keeping_step_ids() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let created = harness.post(&flows(""), &admin, second_factor()).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["builtIn"], false);
    assert_eq!(created.body["kind"], "user");
    let cookie = created.body["steps"][0]["id"].clone();
    assert!(cookie.is_string());

    let path = flows(&format!("/{}", created.body["id"].as_str().unwrap()));
    let changed = json!({
        "alias": "two-factor",
        "steps": [created.body["steps"][0].clone(),
                  {"type": "authenticator", "requirement": "alternative", "provider": "auth-username-password-form"}],
    });
    let replaced = harness.put(&path, &admin, changed).await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.body);
    assert_eq!(replaced.body["steps"][0]["id"], cookie);
    assert!(replaced.body["steps"][1]["id"].is_string());
    assert_eq!(replaced.body["description"], Value::Null);

    let misplaced = harness
        .put(
            &path,
            &admin,
            json!({"alias": "two-factor", "steps": [
                {"type": "authenticator", "requirement": "required", "provider": "no-such-provider"},
                {"type": "authenticator", "requirement": "required", "provider": "conditional-user-configured"},
                {"type": "sub_flow", "requirement": "required", "name": "page", "form": "auth-otp-form", "steps": []},
            ]}),
        )
        .await;
    assert_eq!(misplaced.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        misplaced.fields(),
        ["steps[0].provider", "steps[1].provider", "steps[2].form"]
    );
    let repeated = harness
        .put(
            &path,
            &admin,
            json!({"alias": "two-factor", "steps": [created.body["steps"][0].clone(), created.body["steps"][0].clone()]}),
        )
        .await;
    assert_eq!(repeated.fields(), ["steps"]);
}

#[tokio::test]
async fn step_configurations_are_checked_before_flows_are_stored() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let refused = harness
        .post(
            &flows(""),
            &admin,
            json!({"alias": "misconfigured", "steps": [
                {"type": "authenticator", "requirement": "required", "provider": "deny-access-authenticator",
                 "config": {"error_message": "not a message key"}},
                {"type": "sub_flow", "requirement": "conditional", "name": "credential", "steps": [
                    {"type": "authenticator", "requirement": "required", "provider": "conditional-credential"},
                ]},
                {"type": "authenticator", "requirement": "disabled", "provider": "deny-access-authenticator",
                 "config": {"error_message": "not a message key"}},
            ]}),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(
        refused.fields(),
        [
            "steps[0].config.error_message",
            "steps[1].steps[0].config.credentials"
        ]
    );
}

#[tokio::test]
async fn built_in_flows_are_copied_bound_and_kept() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let listed = harness.get(&flows(""), &admin).await;
    let browser = id_of(&listed.body, "browser");
    let clients = id_of(&listed.body, "clients");
    let built_in = flows(&format!("/{browser}"));
    assert_eq!(
        harness.delete(&built_in, &admin).await.status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        harness.put(&built_in, &admin, second_factor()).await.status,
        StatusCode::CONFLICT
    );

    let copied = harness
        .post(
            &flows(&format!("/{browser}/copies")),
            &admin,
            json!({"alias": "custom-browser"}),
        )
        .await;
    assert_eq!(copied.status, StatusCode::CREATED, "{}", copied.body);
    assert_eq!(copied.body["builtIn"], false);
    assert_ne!(
        copied.body["steps"][0]["id"],
        listed
            .body
            .as_array()
            .unwrap()
            .iter()
            .find(|flow| flow["id"] == browser.as_str())
            .unwrap()["steps"][0]["id"]
    );
    let copy = copied.body["id"].as_str().unwrap().to_owned();

    let bindings = admin_path("/authentication/bindings");
    let wrong = harness
        .put(
            &bindings,
            &admin,
            json!({"browser": clients, "clientAuthentication": browser}),
        )
        .await;
    assert_eq!(wrong.fields(), ["browser", "clientAuthentication"]);
    let bound = harness
        .put(
            &bindings,
            &admin,
            json!({"browser": copy, "clientAuthentication": clients}),
        )
        .await;
    assert_eq!(bound.status, StatusCode::OK, "{}", bound.body);
    assert_eq!(
        harness.get(&bindings, &admin).await.body["browser"],
        copy.as_str()
    );

    let in_use = flows(&format!("/{copy}"));
    assert_eq!(
        harness.delete(&in_use, &admin).await.status,
        StatusCode::CONFLICT
    );
    harness
        .put(
            &bindings,
            &admin,
            json!({"browser": browser, "clientAuthentication": clients}),
        )
        .await;
    assert_eq!(
        harness.delete(&in_use, &admin).await.status,
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn required_actions_are_ordered_and_configured() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let actions = admin_path("/authentication/required-actions");
    let listed = harness.get(&actions, &admin).await;
    let priorities: Vec<i64> = listed
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|action| action["priority"].as_i64().unwrap())
        .collect();
    assert!(priorities.windows(2).all(|pair| pair[0] <= pair[1]));

    let update_password = format!("{actions}/update-password");
    let changed = harness
        .put(
            &update_password,
            &admin,
            json!({"enabled": false, "priority": 1}),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(changed.body["enabled"], false);
    let refused = harness
        .put(
            &update_password,
            &admin,
            json!({"enabled": false, "defaultAction": true, "priority": 1}),
        )
        .await;
    assert_eq!(refused.fields(), ["defaultAction"]);
    assert_eq!(
        harness
            .put(
                &format!("{actions}/nothing"),
                &admin,
                json!({"enabled": true, "priority": 1})
            )
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn providers_are_listed_for_viewers() {
    let harness = Harness::new().await;
    let viewer = harness
        .token(TENANT, REALM, &[management::role::VIEW_REALM])
        .await;
    let listed = harness
        .get(&admin_path("/authentication/providers"), &viewer)
        .await;
    assert_eq!(listed.status, StatusCode::OK);
    let kind = |id: &str| {
        listed
            .body
            .as_array()
            .unwrap()
            .iter()
            .find(|provider| provider["id"] == id)
            .map(|provider| provider["kind"].clone())
    };
    assert_eq!(kind("auth-cookie"), Some(json!("authenticator")));
    assert_eq!(
        kind("conditional-user-configured"),
        Some(json!("condition"))
    );
    assert_eq!(kind("registration-page-form"), Some(json!("form")));
    assert_eq!(
        harness
            .post(&flows(""), &viewer, second_factor())
            .await
            .status,
        StatusCode::FORBIDDEN
    );
}
