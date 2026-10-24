mod common;

use axum::http::StatusCode;
use common::{Harness, REALM, TENANT, admin_path};
use kc_model::vocabulary::management::role;
use serde_json::{Value, json};

const GERMAN: &str = "de";
const LOGIN_TITLE: &str = "loginTitle";
const DO_LOG_IN: &str = "doLogIn";
const ANMELDEN: &str = "Anmelden";
const LOS: &str = "Los";
const STALE: &str = "\"stale\"";

fn texts(path: &str) -> String {
    admin_path(&format!("/localization{path}"))
}

#[tokio::test]
async fn texts_are_replaced_per_locale_and_set_one_by_one() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let all = texts("");
    let locales = || harness.get(&all, &admin);
    assert_eq!(locales().await.body, json!([]));
    let german = texts(&format!("/{GERMAN}"));
    assert_eq!(
        harness.get(&german, &admin).await.body,
        json!({"texts": {}}),
        "a locale without texts reads as empty"
    );

    let replaced = harness
        .put(&german, &admin, json!({"texts": {LOGIN_TITLE: ANMELDEN}}))
        .await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.body);
    assert_eq!(locales().await.body, json!([GERMAN]));
    let one = texts(&format!("/{GERMAN}/{DO_LOG_IN}"));
    assert_eq!(
        harness.put(&one, &admin, json!({"text": LOS})).await.status,
        StatusCode::NO_CONTENT
    );
    let read = harness.get(&german, &admin).await;
    assert_eq!(
        read.body,
        json!({"texts": {LOGIN_TITLE: ANMELDEN, DO_LOG_IN: LOS}})
    );
    let stale = harness
        .put_if(&german, &admin, json!({"texts": {}}), STALE)
        .await;
    assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);

    assert_eq!(
        harness.delete(&one, &admin).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        harness.delete(&one, &admin).await.status,
        StatusCode::NOT_FOUND
    );
    let emptied = harness
        .put_if(
            &german,
            &admin,
            json!({"texts": {}}),
            read.etag().unwrap_or_default(),
        )
        .await;
    assert_eq!(
        emptied.status,
        StatusCode::PRECONDITION_FAILED,
        "the text removed since changed the version"
    );
    let emptied = harness.put(&german, &admin, json!({"texts": {}})).await;
    assert_eq!(emptied.status, StatusCode::OK);
    assert_eq!(
        locales().await.body,
        json!([]),
        "no texts remove the locale"
    );
    assert_eq!(
        harness.delete(&german, &admin).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn keys_must_not_be_blank_nor_too_long() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let long_key = "k".repeat(256);
    let refused = harness
        .put(
            &texts(&format!("/{GERMAN}")),
            &admin,
            json!({"texts": {" ": LOS, long_key.clone(): LOS}}),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    let mut fields = refused.fields();
    fields.sort();
    let mut expected = vec!["texts. ".to_owned(), format!("texts.{long_key}")];
    expected.sort();
    assert_eq!(fields, expected);
}

#[tokio::test]
async fn realm_viewers_read_texts_and_managers_change_them() {
    let harness = Harness::new().await;
    let viewer = harness.token(TENANT, REALM, &[role::VIEW_REALM]).await;
    let german = texts(&format!("/{GERMAN}"));
    assert_eq!(harness.get(&german, &viewer).await.status, StatusCode::OK);
    let body: Value = json!({"texts": {LOGIN_TITLE: ANMELDEN}});
    assert_eq!(
        harness.put(&german, &viewer, body).await.status,
        StatusCode::FORBIDDEN
    );
}
