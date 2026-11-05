//! Organizations' themes over their realm's: layout, colour and images of their own.

use axum::http::{Method, StatusCode};
use serde_json::json;

use crate::common::{Harness, REALM, admin_path};

const PNG: &str = "image/png";
const PNG_BYTES: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR";
const OTHER_PNG_BYTES: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDRother";
const TEAL: &str = "#0f766e";

async fn organization(harness: &Harness, admin: &str) -> String {
    let enabled = harness
        .put(
            &admin_path(""),
            admin,
            json!({"name": REALM, "organizationsEnabled": true}),
        )
        .await;
    assert_eq!(enabled.status, StatusCode::OK, "{}", enabled.body);
    let created = harness
        .post(
            &admin_path("/organizations"),
            admin,
            json!({"name": "Acme", "alias": "acme"}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    created.body["id"].as_str().unwrap().to_owned()
}

async fn upload(
    harness: &Harness,
    path: &str,
    admin: &str,
    bytes: &[u8],
) -> crate::common::Response {
    harness
        .exchange_as(
            Method::PUT,
            &admin_path(path),
            Some(admin),
            Some((PNG, bytes.to_vec())),
            &[],
        )
        .await
}

#[tokio::test]
async fn organizations_set_what_differs_from_their_realm() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let id = organization(&harness, &admin).await;
    let theme = format!("/organizations/{id}/theme");

    assert_eq!(
        harness.get(&admin_path(&theme), &admin).await.body,
        json!({})
    );
    let set = harness
        .put(
            &admin_path(&theme),
            &admin,
            json!({"layout": "minimal", "seed": TEAL}),
        )
        .await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.body);
    assert_eq!(set.body, json!({"layout": "minimal", "seed": TEAL}));

    let logo = upload(&harness, &format!("{theme}/logo"), &admin, PNG_BYTES).await;
    assert_eq!(logo.status, StatusCode::OK, "{}", logo.body);
    assert_eq!(logo.body["logo"], kc_crypto::sha256_hex(PNG_BYTES));
    let kept = harness
        .put(&admin_path(&theme), &admin, json!({"seed": TEAL}))
        .await;
    assert_eq!(
        kept.body,
        json!({"seed": TEAL, "logo": kc_crypto::sha256_hex(PNG_BYTES)}),
        "a theme's PUT keeps its images and unsets what it leaves out"
    );
    let replaced = upload(&harness, &format!("{theme}/logo"), &admin, OTHER_PNG_BYTES).await;
    assert_eq!(
        replaced.body["logo"],
        kc_crypto::sha256_hex(OTHER_PNG_BYTES)
    );
    let removed = harness
        .delete(&admin_path(&format!("{theme}/logo")), &admin)
        .await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    assert_eq!(removed.body, json!({"seed": TEAL}));

    assert_eq!(
        harness
            .get(&admin_path("/settings/theme"), &admin)
            .await
            .body,
        json!({"layout": "split"}),
        "the realm's own settings are untouched"
    );
}

#[tokio::test]
async fn organization_themes_refuse_bad_colours_and_unknown_organizations() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let id = organization(&harness, &admin).await;

    let refused = harness
        .put(
            &admin_path(&format!("/organizations/{id}/theme")),
            &admin,
            json!({"seed": "teal"}),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(refused.fields(), ["seed"]);
    let unknown = format!("/organizations/{}/theme", uuid::Uuid::now_v7());
    assert_eq!(
        harness.get(&admin_path(&unknown), &admin).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        upload(&harness, &format!("{unknown}/logo"), &admin, PNG_BYTES)
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    let logo = upload(
        &harness,
        &format!("/organizations/{id}/theme/logo"),
        &admin,
        PNG_BYTES,
    )
    .await;
    assert_eq!(logo.status, StatusCode::OK);
    let deleted = harness
        .delete(&admin_path(&format!("/organizations/{id}")), &admin)
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.body);
}
