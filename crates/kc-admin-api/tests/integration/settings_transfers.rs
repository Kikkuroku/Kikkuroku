use crate::common::{Harness, TENANT};
use axum::http::StatusCode;
use kc_model::vocabulary::management;
use serde_json::{Value, json};

const MASTER: &str = "master";

fn imports(query: &str) -> String {
    format!("/t/{TENANT}/admin/v1/realm-imports{query}")
}

fn realm(name: &str, suffix: &str) -> String {
    format!("/t/{TENANT}/admin/v1/realms/{name}{suffix}")
}

async fn tenant_admin(harness: &Harness) -> String {
    harness.add_realm(TENANT, MASTER).await;
    harness
        .token(TENANT, MASTER, &[management::role::REALM_ADMIN])
        .await
}

fn settings() -> Value {
    json!({
        "passwordPolicy": {"minLength": 12, "notUsername": true},
        "bruteForce": {"protection": "enabled", "failureFactor": 5},
        "theme": {"layout": "centered", "seed": "#336699"},
    })
}

fn document(name: &str, settings: &Value) -> Value {
    json!({"version": 1, "realm": {"name": name}, "settings": settings})
}

#[tokio::test]
async fn documents_carry_the_settings_a_realm_changed() {
    let harness = Harness::new().await;
    let admin = tenant_admin(&harness).await;
    let created = harness
        .post(&imports(""), &admin, document("shop", &settings()))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let policy = harness
        .get(&realm("shop", "/settings/password-policy"), &admin)
        .await;
    assert_eq!(policy.body["minLength"], 12);

    let exported = harness.get(&realm("shop", "/document"), &admin).await;
    let shown = &exported.body["settings"];
    let groups: Vec<&str> = shown
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(groups, ["bruteForce", "passwordPolicy", "theme"]);
    assert_eq!(shown["bruteForce"]["failureFactor"], 5);
    assert_eq!(
        shown["theme"],
        json!({"layout": "centered", "seed": "#336699"})
    );

    let copied = harness
        .post(&imports(""), &admin, document("outlet", shown))
        .await;
    assert_eq!(copied.status, StatusCode::CREATED, "{}", copied.body);
    let again = harness.get(&realm("outlet", "/document"), &admin).await;
    assert_eq!(&again.body["settings"], shown);
}

#[tokio::test]
async fn only_overwriting_imports_replace_settings() {
    let harness = Harness::new().await;
    let admin = tenant_admin(&harness).await;
    let created = harness
        .post(&imports(""), &admin, document("shop", &json!({})))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let policy_path = realm("shop", "/settings/password-policy");
    let policy = || harness.get(&policy_path, &admin);

    let skipped = harness
        .post(
            &realm("shop", "/imports?strategy=skip"),
            &admin,
            document("shop", &settings()),
        )
        .await;
    assert_eq!(skipped.status, StatusCode::OK, "{}", skipped.body);
    assert_eq!(policy().await.body["minLength"], Value::Null);

    let overwritten = harness
        .post(
            &realm("shop", "/imports?strategy=overwrite"),
            &admin,
            document("shop", &settings()),
        )
        .await;
    assert_eq!(overwritten.status, StatusCode::OK, "{}", overwritten.body);
    assert_eq!(
        overwritten.body["updated"],
        json!([{"kind": "realm", "name": "shop"}])
    );
    assert_eq!(policy().await.body["minLength"], 12);
    let theme = harness.get(&realm("shop", "/settings/theme"), &admin).await;
    assert_eq!(theme.body["layout"], "centered");
}

#[tokio::test]
async fn refused_settings_are_named_on_their_fields() {
    let harness = Harness::new().await;
    let admin = tenant_admin(&harness).await;
    let refused = harness
        .post(
            &imports(""),
            &admin,
            document(
                "shop",
                &json!({
                    "events": {"loginEvents": {"expirationSeconds": 0}},
                    "theme": {"seed": "blue"},
                }),
            ),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(
        refused.fields(),
        [
            "settings.events.loginEvents.expirationSeconds",
            "settings.theme.seed"
        ]
    );
    assert_eq!(
        harness.get(&realm("shop", ""), &admin).await.status,
        StatusCode::NOT_FOUND
    );
}
