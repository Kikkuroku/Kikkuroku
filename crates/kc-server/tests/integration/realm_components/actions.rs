use axum::http::header::LOCATION;
use axum::http::{Method, StatusCode};
use kc_model::vocabulary::required_action;
use serde_json::{Value, json};

use super::realm_path;
use super::steps::{REDIRECT_URI, RIGHT, STEP, fields, past_the_password, server};
use crate::pages::{send, submit};

const ALIAS: &str = "acme-notice";

fn actions(suffix: &str) -> String {
    realm_path(&format!("authentication/required-actions{suffix}"))
}

fn registration(provider: &str, config: &Value) -> Value {
    json!({"alias": ALIAS, "name": "Confirm the notice", "provider": provider, "enabled": true, "config": config})
}

#[tokio::test]
async fn realms_register_the_required_actions_of_their_installations() {
    let admin = server().await;
    admin.install_step().await;

    let (status, body) = admin
        .json(
            Method::POST,
            &actions(""),
            &registration("no-such-action", &json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(fields(&body), ["provider"]);
    let (status, body) = admin
        .json(Method::POST, &actions(""), &registration(STEP, &json!({})))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        fields(&body),
        ["config"],
        "the usage schema requires the answer"
    );

    let due = json!({"answer": RIGHT, "mode": "trigger"});
    let (status, body) = admin
        .json(Method::POST, &actions(""), &registration(STEP, &due))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["provider"], STEP);
    let (status, body) = admin
        .json(Method::POST, &actions(""), &registration(STEP, &due))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "aliases are unique: {body}");

    let (asked, cookies) = past_the_password(&admin.app).await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    assert!(
        asked.body.contains("<h2>Confirm the notice</h2>"),
        "{}",
        asked.body
    );
    let done = send(&admin.app, submit(&asked, &[("answer", RIGHT)], &cookies)).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.body);
    let location = done.headers[LOCATION].to_str().unwrap();
    assert!(location.starts_with(REDIRECT_URI), "{location}");

    let (status, body) = admin
        .call(
            Method::DELETE,
            &actions(&format!("/{}", required_action::TERMS_AND_CONDITIONS)),
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "built-in actions stay: {body}"
    );
    let (status, _) = admin
        .call(Method::DELETE, &actions(&format!("/{ALIAS}")), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (signed_in, _) = past_the_password(&admin.app).await;
    assert_eq!(
        signed_in.status,
        StatusCode::SEE_OTHER,
        "{}",
        signed_in.body
    );
}
