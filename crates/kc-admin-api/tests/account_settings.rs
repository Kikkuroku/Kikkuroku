mod common;

use axum::http::StatusCode;
use common::{Harness, REALM, TENANT, admin_path};
use serde_json::json;

const ACCOUNT: &str = "/settings/account";
const ACR_LEVELS: &str = "/settings/acr-levels";

#[tokio::test]
async fn the_account_api_step_up_is_set_per_realm() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let defaults = harness.get(&admin_path(ACCOUNT), &admin).await;
    assert_eq!(defaults.status, StatusCode::OK);
    assert_eq!(defaults.body, json!({"reauthenticationSeconds": 300}));

    let unmapped = harness
        .put(
            &admin_path(ACCOUNT),
            &admin,
            json!({"reauthenticationSeconds": 0, "level": "gold"}),
        )
        .await;
    assert_eq!(unmapped.status, StatusCode::BAD_REQUEST);
    assert_eq!(unmapped.fields(), ["reauthenticationSeconds", "level"]);

    harness
        .put(
            &admin_path(ACR_LEVELS),
            &admin,
            json!({"acrLevels": {"gold": 2}}),
        )
        .await;
    let gold = harness
        .put(
            &admin_path(ACCOUNT),
            &admin,
            json!({"reauthenticationSeconds": 120, "level": "gold"}),
        )
        .await;
    assert_eq!(gold.status, StatusCode::OK, "{}", gold.body);
    let realm = harness.realm(TENANT, REALM).await;
    assert_eq!(realm.account.reauthentication.as_secs(), 120);
    assert_eq!(
        realm.account.level.map(|acr| acr.to_string()).as_deref(),
        Some("gold")
    );
}
