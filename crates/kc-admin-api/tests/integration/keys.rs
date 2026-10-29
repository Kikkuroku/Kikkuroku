use crate::common::{Harness, REALM, TENANT, admin_path};
use axum::http::StatusCode;
use kc_model::vocabulary::management;
use serde_json::{Value, json};

fn by_algorithm<'a>(keys: &'a Value, algorithm: &str) -> Vec<&'a Value> {
    keys.as_array()
        .unwrap()
        .iter()
        .filter(|key| key["algorithm"] == algorithm)
        .collect()
}

#[tokio::test]
async fn keys_are_listed_with_their_public_parts_only() {
    let harness = Harness::new().await;
    let viewer = harness
        .token(TENANT, REALM, &[management::role::VIEW_REALM])
        .await;
    let listed = harness.get(&admin_path("/keys"), &viewer).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    let rsa = by_algorithm(&listed.body, "RS256");
    assert_eq!(rsa.len(), 1);
    assert_eq!(rsa[0]["status"], "active");
    assert_eq!(rsa[0]["publicKey"]["kty"], "RSA");
    assert_eq!(rsa[0]["publicKey"].get("d"), None);
    assert!(rsa[0]["certificate"].is_string());
    assert_eq!(rsa[0]["publicKey"]["x5c"][0], rsa[0]["certificate"]);
    let hmac = by_algorithm(&listed.body, "HS512");
    assert_eq!(hmac[0].get("publicKey"), None);
    assert_eq!(hmac[0].get("certificate"), None);
    assert!(!listed.body.to_string().contains("material"));
    let forbidden = harness
        .post(&admin_path("/keys"), &viewer, json!({"algorithm": "ES256"}))
        .await;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn keys_are_generated_and_rotated() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let generated = harness
        .post(&admin_path("/keys"), &admin, json!({"algorithm": "ES256"}))
        .await;
    assert_eq!(generated.status, StatusCode::CREATED, "{}", generated.body);
    assert_eq!(generated.body["publicKey"]["crv"], "P-256");
    assert_eq!(generated.body["priority"], 100);

    let before = harness.get(&admin_path("/keys"), &admin).await;
    let previous = by_algorithm(&before.body, "RS256")[0].clone();
    let rotated = harness
        .post(
            &admin_path("/keys/rotations"),
            &admin,
            json!({"algorithm": "RS256"}),
        )
        .await;
    assert_eq!(rotated.status, StatusCode::CREATED, "{}", rotated.body);
    assert_eq!(rotated.body["status"], "active");
    assert_eq!(
        rotated.body["priority"],
        previous["priority"].as_i64().unwrap() + 1
    );
    let after = harness.get(&admin_path("/keys"), &admin).await;
    let rsa = by_algorithm(&after.body, "RS256");
    assert_eq!(rsa.len(), 2);
    assert_eq!(rsa[0]["id"], rotated.body["id"]);
    assert_eq!(rsa[1]["id"], previous["id"]);
    assert_eq!(rsa[1]["status"], "passive");
}

#[tokio::test]
async fn the_last_active_key_of_an_algorithm_stays() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let listed = harness.get(&admin_path("/keys"), &admin).await;
    let hmac = by_algorithm(&listed.body, "HS512")[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let path = admin_path(&format!("/keys/{hmac}"));

    let disabled = harness
        .put(
            &path,
            &admin,
            json!({"status": "disabled", "priority": 100}),
        )
        .await;
    assert_eq!(disabled.status, StatusCode::CONFLICT, "{}", disabled.body);
    assert!(disabled.body["detail"].as_str().unwrap().contains("HS512"));
    assert_eq!(
        harness.delete(&path, &admin).await.status,
        StatusCode::CONFLICT
    );
    let reprioritized = harness
        .put(&path, &admin, json!({"status": "active", "priority": 7}))
        .await;
    assert_eq!(reprioritized.status, StatusCode::OK);
    assert_eq!(reprioritized.body["priority"], 7);

    harness
        .post(
            &admin_path("/keys/rotations"),
            &admin,
            json!({"algorithm": "HS512"}),
        )
        .await;
    let retired = harness.get(&path, &admin).await;
    assert_eq!(retired.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        harness
            .put(&path, &admin, json!({"status": "disabled", "priority": 7}))
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        harness.delete(&path, &admin).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        harness.delete(&path, &admin).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn encryption_keys_are_listed_generated_and_kept() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let listed = harness.get(&admin_path("/keys"), &admin).await;
    let [encryption] = by_algorithm(&listed.body, "RSA-OAEP")[..] else {
        panic!("one RSA-OAEP key in {}", listed.body)
    };
    assert_eq!(encryption["publicKey"]["kty"], "RSA");
    assert_eq!(encryption["publicKey"]["use"], "enc");
    assert_eq!(encryption["publicKey"].get("alg"), None);
    assert!(encryption["certificate"].is_string());
    let path = admin_path(&format!("/keys/{}", encryption["id"].as_str().unwrap()));
    let disabled = harness
        .put(
            &path,
            &admin,
            json!({"status": "disabled", "priority": 100}),
        )
        .await;
    assert_eq!(disabled.status, StatusCode::CONFLICT, "{}", disabled.body);
    assert!(
        disabled.body["detail"]
            .as_str()
            .unwrap()
            .contains("RSA-OAEP")
    );

    let rotated = harness
        .post(
            &admin_path("/keys/rotations"),
            &admin,
            json!({"algorithm": "RSA-OAEP"}),
        )
        .await;
    assert_eq!(rotated.status, StatusCode::CREATED, "{}", rotated.body);
    assert_eq!(rotated.body["algorithm"], "RSA-OAEP");
    assert_eq!(rotated.body["publicKey"]["use"], "enc");
    let after = harness.get(&admin_path("/keys"), &admin).await;
    let keys = by_algorithm(&after.body, "RSA-OAEP");
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[1]["status"], "passive");
}
