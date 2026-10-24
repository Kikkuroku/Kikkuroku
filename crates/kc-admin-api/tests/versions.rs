mod common;

use axum::http::StatusCode;
use common::{Harness, admin_path};
use serde_json::{Value, json};

const ROLE: &str = "auditor";
const MAPPER: &str = "tier";
const ANY: &str = "*";
const MALFORMED: &str = "no-quotes";
const MIN_LENGTH: u32 = 12;

fn described(description: &str) -> Value {
    json!({"name": ROLE, "description": description})
}

#[tokio::test]
async fn changes_apply_only_to_the_version_they_were_made_against() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let created = harness
        .post(&admin_path("/roles"), &admin, described("first"))
        .await;
    let path = admin_path(&format!("/roles/{}", created.body["id"].as_str().unwrap()));

    let read = harness.get(&path, &admin).await;
    let first = read.etag().expect("a read answers its version").to_owned();
    assert_eq!(
        harness.get(&path, &admin).await.etag(),
        Some(first.as_str())
    );

    let updated = harness
        .put_if(&path, &admin, described("second"), &first)
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.body);
    let second = updated.etag().unwrap().to_owned();
    assert_ne!(second, first);
    assert_eq!(
        harness.get(&path, &admin).await.etag(),
        Some(second.as_str())
    );

    let outdated = harness
        .put_if(&path, &admin, described("third"), &first)
        .await;
    assert_eq!(outdated.status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(outdated.kind(), "precondition_failed");
    assert_eq!(outdated.body["code"], "error-outdated");
    assert_eq!(
        harness.get(&path, &admin).await.body["description"],
        "second"
    );

    let weak = harness
        .put_if(&path, &admin, described("third"), &format!("W/{second}"))
        .await;
    assert_eq!(weak.status, StatusCode::PRECONDITION_FAILED);
    let listed = format!("{first}, {second}");
    let either = harness
        .put_if(&path, &admin, described("third"), &listed)
        .await;
    assert_eq!(either.status, StatusCode::OK, "{}", either.body);
    let any = harness
        .put_if(&path, &admin, described("fourth"), ANY)
        .await;
    assert_eq!(any.status, StatusCode::OK);
    let unconditional = harness.put(&path, &admin, described("fifth")).await;
    assert_eq!(unconditional.status, StatusCode::OK);

    let malformed = harness
        .put_if(&path, &admin, described("sixth"), MALFORMED)
        .await;
    assert_eq!(malformed.status, StatusCode::BAD_REQUEST);
    assert_eq!(malformed.body["code"], "error-not-an-entity-tag");
}

#[tokio::test]
async fn each_settings_group_has_its_own_version() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let sessions = admin_path("/settings/sessions");
    let policy = admin_path("/settings/password-policy");
    let read_sessions = harness.get(&sessions, &admin).await;
    let read_policy = harness.get(&policy, &admin).await;

    let unchanged = harness
        .put_if(
            &policy,
            &admin,
            read_policy.body.clone(),
            read_policy.etag().unwrap(),
        )
        .await;
    assert_eq!(
        unchanged.etag(),
        read_policy.etag(),
        "an unchanged group keeps its version"
    );
    let stricter = json!({"minLength": MIN_LENGTH, "notUsername": true});
    let changed = harness
        .put_if(&policy, &admin, stricter, read_policy.etag().unwrap())
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_ne!(changed.etag(), read_policy.etag());
    let kept = harness
        .put_if(
            &sessions,
            &admin,
            read_sessions.body.clone(),
            read_sessions.etag().unwrap(),
        )
        .await;
    assert_eq!(
        kept.status,
        StatusCode::OK,
        "other groups keep their version: {}",
        kept.body
    );
}

#[tokio::test]
async fn versions_of_missing_resources_never_match() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let scopes = harness.get(&admin_path("/client-scopes"), &admin).await;
    let scope = scopes.body["items"][0]["id"].as_str().unwrap().to_owned();
    let mapper = admin_path(&format!("/client-scopes/{scope}/protocol-mappers/{MAPPER}"));
    let body =
        json!({"mapping": {"type": "hardcoded", "value": "gold", "claim": {"path": MAPPER}}});

    let refused = harness.put_if(&mapper, &admin, body.clone(), ANY).await;
    assert_eq!(refused.status, StatusCode::PRECONDITION_FAILED);
    let created = harness.put(&mapper, &admin, body.clone()).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let version = created.etag().unwrap().to_owned();
    assert_eq!(
        harness.get(&mapper, &admin).await.etag(),
        Some(version.as_str())
    );
    let replaced = harness.put_if(&mapper, &admin, body, &version).await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.body);
}
