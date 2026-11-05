use crate::common::{ADMIN_REALM, Harness, SYSTEM, TENANT};
use axum::http::StatusCode;
use kc_admin_api::representation::{ExtensionPoint, ProviderCatalog};
use kc_model::vocabulary::management::role;
use serde_json::{Value, json};

const RS256: &str = "RS256";
const AUTHORIZATION_CODE: &str = "authorization_code";
const AUDIT_SINK: &str = "audit";
const TIER_MAPPER: &str = "tier";

fn server_info(tenant: &str) -> String {
    format!("/t/{tenant}/admin/v1/server-info")
}

#[tokio::test]
async fn operators_see_what_the_installation_supports() {
    let harness = Harness::new().await;
    let operator = harness
        .token(SYSTEM, ADMIN_REALM, &[role::VIEW_TENANTS])
        .await;
    let info = harness.get(&server_info(SYSTEM), &operator).await;
    assert_eq!(info.status, StatusCode::OK, "{}", info.body);
    assert!(info.body["version"].as_str().is_some_and(|v| !v.is_empty()));
    let contains = |member: &str, value: &str| {
        info.body[member]
            .as_array()
            .is_some_and(|values: &Vec<Value>| values.contains(&json!(value)))
    };
    assert!(contains("keyAlgorithms", RS256));
    assert!(contains("grantTypes", AUTHORIZATION_CODE));
    assert!(
        info.body["authenticators"]
            .as_array()
            .is_some_and(|providers| !providers.is_empty())
    );

    harness.add_realm(TENANT, ADMIN_REALM).await;
    let tenant_admin = harness
        .token(TENANT, ADMIN_REALM, &[role::REALM_ADMIN])
        .await;
    assert_eq!(
        harness
            .get(&server_info(TENANT), &tenant_admin)
            .await
            .status,
        StatusCode::NOT_FOUND,
        "only the system tenant addresses the installation"
    );
}

#[tokio::test]
async fn operators_see_the_providers_of_each_extension_point() {
    let catalog = ProviderCatalog::default()
        .with(ExtensionPoint::EventSink, [AUDIT_SINK])
        .with(ExtensionPoint::ProtocolMapper, [TIER_MAPPER])
        .with(ExtensionPoint::EventSink, [AUDIT_SINK]);
    let harness = Harness::configured(|state| state.with_providers(catalog)).await;
    let operator = harness
        .token(SYSTEM, ADMIN_REALM, &[role::VIEW_TENANTS])
        .await;
    let info = harness.get(&server_info(SYSTEM), &operator).await;
    assert_eq!(info.status, StatusCode::OK, "{}", info.body);
    assert_eq!(
        info.body["providers"],
        json!({"protocol-mapper": [TIER_MAPPER], "event-sink": [AUDIT_SINK]})
    );
}
