//! The realm's typed theme settings: a layout and the colour of the pages' palette.

use axum::http::{Method, StatusCode};
use serde_json::json;

use crate::common::{Harness, admin_path};

const THEME: &str = "/settings/theme";
const TEAL: &str = "#0f766e";
const SHOUTED_TEAL: &str = "#0F766E";

#[tokio::test]
async fn theme_settings_choose_a_layout_and_a_colour() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let path = admin_path(THEME);

    let initial = harness.get(&path, &admin).await;
    assert_eq!(initial.status, StatusCode::OK, "{}", initial.body);
    assert_eq!(initial.body, json!({"layout": "split"}));

    let set = harness
        .put(
            &path,
            &admin,
            json!({"layout": "background", "seed": SHOUTED_TEAL}),
        )
        .await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.body);
    assert_eq!(set.body, json!({"layout": "background", "seed": TEAL}));
    assert_eq!(harness.get(&path, &admin).await.body, set.body);

    let reset = harness.put(&path, &admin, json!({})).await;
    assert_eq!(reset.body, json!({"layout": "split"}));
}

#[tokio::test]
async fn theme_settings_refuse_what_is_not_a_colour_or_a_layout() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let path = admin_path(THEME);

    let refused = harness
        .put(
            &path,
            &admin,
            json!({"seed": "#0f766e;} body{display:none"}),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(refused.fields(), ["seed"]);

    let unknown = harness
        .put(&path, &admin, json!({"layout": "carousel"}))
        .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST, "{}", unknown.body);
    assert_eq!(
        harness.get(&path, &admin).await.body,
        json!({"layout": "split"})
    );
}

const LOGO: &str = "/settings/theme/logo";
const PANEL: &str = "/settings/theme/panel";
const PNG: &str = "image/png";
const JPEG: &str = "image/jpeg";
const SVG: &str = "image/svg+xml";
const PNG_BYTES: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR";
const JPEG_BYTES: &[u8] = b"\xFF\xD8\xFF\xE0\0\x10JFIF";
const SVG_TEXT: &str = "<svg xmlns=\"http://www.w3.org/2000/svg\"/>";

fn digest(bytes: &[u8]) -> String {
    kc_crypto::sha256_hex(bytes)
}

async fn upload(
    harness: &Harness,
    path: &str,
    admin: &str,
    media_type: &str,
    bytes: &[u8],
) -> crate::common::Response {
    harness
        .exchange_as(
            Method::PUT,
            &admin_path(path),
            Some(admin),
            Some((media_type, bytes.to_vec())),
            &[],
        )
        .await
}

#[tokio::test]
async fn images_are_uploaded_into_their_slots_and_removed() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;

    let logo = upload(&harness, LOGO, &admin, PNG, PNG_BYTES).await;
    assert_eq!(logo.status, StatusCode::OK, "{}", logo.body);
    assert_eq!(
        logo.body,
        json!({"layout": "split", "logo": digest(PNG_BYTES)})
    );
    let panel = upload(&harness, PANEL, &admin, JPEG, JPEG_BYTES).await;
    assert_eq!(panel.body["panel"], digest(JPEG_BYTES));
    assert_eq!(panel.body["logo"], digest(PNG_BYTES));

    let settings = harness
        .put(&admin_path(THEME), &admin, json!({"layout": "centered"}))
        .await;
    assert_eq!(
        settings.body,
        json!({
            "layout": "centered",
            "logo": digest(PNG_BYTES),
            "panel": digest(JPEG_BYTES),
        }),
        "the settings keep the images"
    );

    let svg = upload(&harness, LOGO, &admin, SVG, SVG_TEXT.as_bytes()).await;
    assert_eq!(svg.body["logo"], digest(SVG_TEXT.as_bytes()));
    let removed = harness.delete(&admin_path(LOGO), &admin).await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    assert_eq!(
        removed.body,
        json!({"layout": "centered", "panel": digest(JPEG_BYTES)})
    );
}

#[tokio::test]
async fn images_must_be_what_their_content_type_says_and_small_enough() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;

    let mislabelled = upload(&harness, LOGO, &admin, JPEG, PNG_BYTES).await;
    assert_eq!(mislabelled.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let page = upload(&harness, LOGO, &admin, SVG, b"<html><svg></svg></html>").await;
    assert_eq!(page.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let scripted = br#"<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>"#;
    let scripted = upload(&harness, LOGO, &admin, SVG, scripted).await;
    assert_eq!(
        scripted.status,
        StatusCode::BAD_REQUEST,
        "{}",
        scripted.body
    );
    assert!(
        scripted.body.to_string().contains("script"),
        "{}",
        scripted.body
    );
    let gif = upload(&harness, LOGO, &admin, "image/gif", b"GIF89a").await;
    assert_eq!(gif.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let huge = [PNG_BYTES, &vec![0; 2 * 1024 * 1024]].concat();
    let too_large = upload(&harness, PANEL, &admin, PNG, &huge).await;
    assert_eq!(
        too_large.status,
        StatusCode::BAD_REQUEST,
        "{}",
        too_large.body
    );
    let elsewhere = upload(&harness, "/settings/theme/favicon", &admin, PNG, PNG_BYTES).await;
    assert_eq!(
        elsewhere.status,
        StatusCode::NOT_FOUND,
        "{}",
        elsewhere.body
    );
    assert_eq!(
        harness.get(&admin_path(THEME), &admin).await.body,
        json!({"layout": "split"}),
        "nothing refused was kept"
    );
}
