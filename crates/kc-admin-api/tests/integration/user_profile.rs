use crate::common::{Harness, admin_path};
use axum::http::StatusCode;
use serde_json::{Value, json};

fn names(attributes: &Value) -> Vec<&str> {
    attributes
        .as_array()
        .unwrap()
        .iter()
        .map(|attribute| attribute["name"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn the_user_profile_is_configured_and_drives_user_attributes() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let path = admin_path("/settings/user-profile");

    let default = harness.get(&path, &admin).await;
    assert_eq!(default.status, StatusCode::OK);
    assert_eq!(
        names(&default.body["attributes"]),
        ["username", "email", "firstName", "lastName"]
    );
    assert_eq!(default.body["unmanagedAttributes"], "disabled");

    let attributes: Vec<Value> = default.body["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .cloned()
        .chain([
            json!({
                "name": "phoneNumber",
                "displayName": "Phone number",
                "validations": [{"type": "pattern", "pattern": "^[0-9+ ]+$"}],
            }),
            json!({
                "name": "employeeId",
                "permissions": {"view": ["admin", "user"], "edit": ["user"]},
            }),
        ])
        .collect();
    let configured = harness
        .put(
            &path,
            &admin,
            json!({"attributes": attributes, "groups": default.body["groups"]}),
        )
        .await;
    assert_eq!(configured.status, StatusCode::OK, "{}", configured.body);

    let created = harness
        .post(
            &admin_path("/users"),
            &admin,
            json!({"username": "jane", "attributes": {"phoneNumber": ["+48 123"]}}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let invalid_phone = harness
        .post(
            &admin_path("/users"),
            &admin,
            json!({"username": "joe", "attributes": {"phoneNumber": ["call me"]}}),
        )
        .await;
    assert_eq!(invalid_phone.fields(), ["attributes.phoneNumber"]);

    let metadata = harness
        .get(
            &admin_path(&format!(
                "/users/{}/profile",
                created.body["id"].as_str().unwrap()
            )),
            &admin,
        )
        .await;
    assert_eq!(metadata.status, StatusCode::OK);
    let access = |name: &str| {
        metadata.body["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|attribute| attribute["name"] == name)
            .map(|attribute| attribute["access"].clone())
    };
    assert_eq!(access("phoneNumber"), Some(json!("optional")));
    assert_eq!(access("employeeId"), Some(json!("read_only")));
}

#[tokio::test]
async fn broken_profile_configurations_are_rejected_with_their_paths() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let broken = harness
        .put(
            &admin_path("/settings/user-profile"),
            &admin,
            json!({"attributes": [
                {"name": "username"},
                {"name": "username"},
                {"name": "badge", "group": "nowhere"},
                {"name": "code", "validations": [{"type": "pattern", "pattern": "("}]},
                {"name": "size", "input": {"kind": "select"}},
                {
                    "name": "shirt",
                    "input": {"kind": "select_radio_buttons"},
                    "validations": [{"type": "options", "values": ["s", "m"]}],
                },
            ]}),
        )
        .await;
    assert_eq!(broken.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        broken.fields(),
        [
            "attributes[1].name",
            "attributes[2].group",
            "attributes[3].validations",
            "attributes[4].input"
        ],
        "a select needs the options it offers"
    );
}
