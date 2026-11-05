//! The realm's typed theme settings: a layout and the colour of the pages' palette.

use axum::http::StatusCode;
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
