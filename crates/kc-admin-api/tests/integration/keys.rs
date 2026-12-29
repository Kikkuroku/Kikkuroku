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

/// An ES256 key made outside the realm: its PKCS #8 private key and certificate in PEM, and the
/// kid the realm names it by.
fn made_elsewhere() -> (String, String, String) {
    let key = kc_crypto::generate_key(
        kc_model::RealmKeyId::generate(),
        kc_model::TenantContext::new(kc_model::TenantId::generate())
            .realm(kc_model::RealmId::generate()),
        kc_model::KeyAlgorithm::Es256,
        kc_model::Timestamp::now(),
    )
    .unwrap();
    let kc_model::KeyMaterial::Pkcs8(der) = &key.material else {
        panic!("an asymmetric key");
    };
    let der = kc_crypto::from_base64url(der.expose()).unwrap();
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        kc_crypto::base64(&der)
    );
    let certificate = kc_crypto::x509::Certificate::from_base64(key.certificate.unwrap().as_str())
        .unwrap()
        .to_pem();
    (pem, certificate, key.kid)
}

#[tokio::test]
async fn keys_made_elsewhere_are_imported() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let (pem, certificate, kid) = made_elsewhere();
    let body = json!({
        "algorithm": "ES256",
        "material": {"privateKey": {"pem": pem, "certificate": certificate}},
        "status": "passive",
    });
    let imported = harness
        .post(&admin_path("/keys/imports"), &admin, body.clone())
        .await;
    assert_eq!(imported.status, StatusCode::CREATED, "{}", imported.body);
    assert_eq!(imported.body["kid"], kid);
    assert_eq!(imported.body["status"], "passive");
    assert_eq!(imported.body["publicKey"]["crv"], "P-256");
    assert!(!imported.body.to_string().contains("PRIVATE"));
    let again = harness
        .post(&admin_path("/keys/imports"), &admin, body)
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT, "the same key twice");

    let secret = harness
        .post(
            &admin_path("/keys/imports"),
            &admin,
            json!({
                "algorithm": "HS256",
                "material": {"secret": {"base64": kc_crypto::base64(&[7; 32])}},
            }),
        )
        .await;
    assert_eq!(secret.status, StatusCode::CREATED, "{}", secret.body);
    assert_eq!(secret.body.get("publicKey"), None);
}

#[tokio::test]
async fn unusable_key_material_is_refused() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let (pem, _, _) = made_elsewhere();
    let (_, other_certificate, _) = made_elsewhere();
    for material in [
        json!({"secret": {"base64": kc_crypto::base64(&[7; 31])}}),
        json!({"secret": {"base64": "not base64!"}}),
    ] {
        let refused = harness
            .post(
                &admin_path("/keys/imports"),
                &admin,
                json!({"algorithm": "HS256", "material": material}),
            )
            .await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
        assert_eq!(refused.body["code"], "error-unusable-key");
    }
    for (algorithm, material) in [
        ("RS256", json!({"privateKey": {"pem": pem}})),
        (
            "ES256",
            json!({"privateKey": {"pem": pem, "certificate": other_certificate}}),
        ),
        (
            "ES256",
            json!({"privateKey": {"pem": "-----BEGIN PRIVATE KEY-----"}}),
        ),
    ] {
        let refused = harness
            .post(
                &admin_path("/keys/imports"),
                &admin,
                json!({"algorithm": algorithm, "material": material}),
            )
            .await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
        assert_eq!(refused.body["code"], "error-unusable-key");
    }
    let viewer = harness
        .token(TENANT, REALM, &[management::role::VIEW_REALM])
        .await;
    let forbidden = harness
        .post(
            &admin_path("/keys/imports"),
            &viewer,
            json!({"algorithm": "ES256", "material": {"privateKey": {"pem": pem}}}),
        )
        .await;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn only_realm_admins_add_change_or_remove_keys() {
    let harness = Harness::new().await;
    let manager = harness
        .token(TENANT, REALM, &[management::role::MANAGE_REALM])
        .await;
    let listed = harness.get(&admin_path("/keys"), &manager).await;
    assert_eq!(listed.status, StatusCode::OK);
    let key = admin_path(&format!("/keys/{}", listed.body[0]["id"].as_str().unwrap()));
    let (pem, certificate, _) = made_elsewhere();
    let import = json!({
        "algorithm": "ES256",
        "material": {"privateKey": {"pem": pem, "certificate": certificate}},
    });
    let algorithm = json!({"algorithm": "ES256"});
    let change = json!({"status": "passive", "priority": 1});
    assert_eq!(
        [
            harness
                .post(&admin_path("/keys/imports"), &manager, import)
                .await,
            harness
                .post(&admin_path("/keys"), &manager, algorithm.clone())
                .await,
            harness
                .post(&admin_path("/keys/rotations"), &manager, algorithm)
                .await,
            harness.put(&key, &manager, change).await,
            harness.delete(&key, &manager).await,
        ]
        .map(|answer| answer.status),
        [StatusCode::FORBIDDEN; 5]
    );
}
