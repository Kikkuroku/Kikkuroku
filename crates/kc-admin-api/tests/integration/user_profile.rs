use std::sync::Arc;

use crate::common::{Harness, REALM, TENANT, admin_path, created_id};
use async_trait::async_trait;
use axum::http::StatusCode;
use kc_core::user_profile::{AsyncValidator, CustomValidator, CustomViolation, ValidatorRegistry};
use kc_model::{ProviderId, RealmContext, StringMap};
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
                    "input": {"kind": "select_radio_buttons", "optionLabels": {"s": "Small"}},
                    "validations": [{"type": "options", "values": ["s", "m"]}],
                },
                {
                    "name": "hat",
                    "input": {"kind": "select", "optionLabels": {"xl": "Extra large"}},
                    "validations": [{"type": "options", "values": ["s"]}],
                },
                {"name": "email", "multivalued": true},
                {
                    "name": "age",
                    "validations": [
                        {"type": "integer", "min": 120, "max": 18},
                        {"type": "length", "min": 1, "max": 3},
                    ],
                },
                {"name": "colour", "validations": [{"type": "options", "values": []}]},
                {"name": "firstName", "defaultValue": "Jane"},
                {"name": "level", "defaultValue": "high", "validations": [{"type": "integer"}]},
                {"name": "tier", "defaultValue": "3", "validations": [{"type": "integer"}]},
            ], "groups": [{"name": "extra"}, {"name": "extra"}]}),
        )
        .await;
    assert_eq!(broken.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        broken.fields(),
        [
            "attributes[1].name",
            "attributes[2].group",
            "attributes[3].validations",
            "attributes[4].input",
            "attributes[6].input",
            "attributes[7].multivalued",
            "attributes[8].validations",
            "attributes[9].validations",
            "attributes[10].defaultValue",
            "attributes[11].defaultValue",
            "groups[1].name"
        ],
        "selects need the options they offer and label only those"
    );
    let codes: Vec<&str> = broken.body["errors"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|error| error["code"].as_str())
        .collect();
    for code in [
        "error-input-without-options",
        "error-unknown-option-label",
        "error-multivalued-identity",
        "error-inverted-bounds",
        "error-default-for-root-attribute",
        "error-invalid-default-value",
    ] {
        assert!(codes.contains(&code), "{code} in {codes:?}");
    }
}

const PIN: &str = "pin";
const DEPARTMENT: &str = "department";

/// The profile with a `pin` only users may see, and `policy` for unmanaged attributes.
async fn configure(harness: &Harness, admin: &str, policy: &str) {
    let path = admin_path("/settings/user-profile");
    let current = harness.get(&path, admin).await;
    let attributes: Vec<Value> = current.body["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|attribute| attribute["name"] != PIN)
        .cloned()
        .chain([json!({
            "name": PIN,
            "permissions": {"view": ["user"], "edit": ["user"]},
        })])
        .collect();
    let configured = harness
        .put(
            &path,
            admin,
            json!({
                "attributes": attributes,
                "groups": current.body["groups"],
                "unmanagedAttributes": policy,
            }),
        )
        .await;
    assert_eq!(configured.status, StatusCode::OK, "{}", configured.body);
}

#[tokio::test]
async fn admins_see_the_attributes_the_profile_and_the_policy_show_them() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    configure(&harness, &admin, "admin_edit").await;
    let id = created_id(
        &harness,
        &admin,
        "/users",
        json!({"username": "jane", "attributes": {DEPARTMENT: ["it"]}}),
    )
    .await;
    let realm = harness.realm(TENANT, REALM).await;
    let tx = harness.store.begin(realm.context().tenant()).await.unwrap();
    let user = tx
        .users()
        .get(realm.context(), id.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    tx.users()
        .update(user.with_attribute(PIN, ["1234".to_owned()]))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let user_path = admin_path(&format!("/users/{id}"));
    let attributes = |response: &crate::common::Response| response.body["attributes"].clone();

    let editable = harness.get(&user_path, &admin).await;
    assert_eq!(
        attributes(&editable),
        json!({DEPARTMENT: ["it"]}),
        "the pin is the user's only"
    );

    configure(&harness, &admin, "admin_view").await;
    let viewable = harness.get(&user_path, &admin).await;
    assert_eq!(attributes(&viewable), json!({DEPARTMENT: ["it"]}));
    let changed = harness
        .put(
            &user_path,
            &admin,
            json!({"username": "jane", "attributes": {DEPARTMENT: ["sales"]}}),
        )
        .await;
    assert_eq!(changed.fields(), ["attributes.department"], "read-only now");

    configure(&harness, &admin, "disabled").await;
    let hidden = harness.get(&user_path, &admin).await;
    assert_eq!(attributes(&hidden), json!({}));
    let unchanged = harness
        .put(&user_path, &admin, json!({"username": "jane"}))
        .await;
    assert_eq!(unchanged.status, StatusCode::OK, "{}", unchanged.body);

    configure(&harness, &admin, "admin_view").await;
    assert_eq!(
        attributes(&harness.get(&user_path, &admin).await),
        json!({DEPARTMENT: ["it"]}),
        "hidden attributes are kept"
    );
}

const EVEN_LENGTH: &str = "even-length";
const ODD_LENGTH: &str = "oddLength";
const CODE: &str = "code";

/// Accepts values of an even number of characters.
struct EvenLength;

impl CustomValidator for EvenLength {
    fn check(&self, _: &StringMap, value: &str) -> Result<(), CustomViolation> {
        if value.chars().count().is_multiple_of(2) {
            Ok(())
        } else {
            Err(CustomViolation::new(ODD_LENGTH))
        }
    }
}

#[tokio::test]
async fn custom_validators_of_the_state_check_user_attributes() {
    let validators = ValidatorRegistry::new().with_custom(
        ProviderId::parse(EVEN_LENGTH).unwrap(),
        Arc::new(EvenLength),
    );
    let harness = Harness::configured(|state| state.with_validators(validators)).await;
    let admin = harness.admin().await;
    let path = admin_path("/settings/user-profile");
    let current = harness.get(&path, &admin).await;
    let attributes: Vec<Value> = current.body["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .cloned()
        .chain([json!({
            "name": CODE,
            "validations": [{"type": "custom", "validator": EVEN_LENGTH}],
        })])
        .collect();
    let configured = harness
        .put(
            &path,
            &admin,
            json!({"attributes": attributes, "groups": current.body["groups"]}),
        )
        .await;
    assert_eq!(configured.status, StatusCode::OK, "{}", configured.body);

    let odd = harness
        .post(
            &admin_path("/users"),
            &admin,
            json!({"username": "jane", "attributes": {CODE: ["abc"]}}),
        )
        .await;
    assert_eq!(odd.fields(), ["attributes.code"]);
    assert_eq!(odd.body["errors"][0]["code"], ODD_LENGTH);
    let even = harness
        .post(
            &admin_path("/users"),
            &admin,
            json!({"username": "jane", "attributes": {CODE: ["abcd"]}}),
        )
        .await;
    assert_eq!(even.status, StatusCode::CREATED, "{}", even.body);
}

const NO_X: &str = "noX";
const REMOTE: &str = "remote-check";

/// Refuses values containing `x`, after yielding: an awaited validator.
struct Remote;

#[async_trait]
impl AsyncValidator for Remote {
    async fn check(
        &self,
        _: RealmContext,
        _: &StringMap,
        value: &str,
    ) -> Result<(), CustomViolation> {
        tokio::task::yield_now().await;
        if value.contains('x') {
            Err(CustomViolation::new(NO_X))
        } else {
            Ok(())
        }
    }
}

#[tokio::test]
async fn awaited_validators_check_users_created_updated_and_imported() {
    let validators =
        ValidatorRegistry::new().with_awaited(ProviderId::parse(REMOTE).unwrap(), Arc::new(Remote));
    let harness = Harness::configured(|state| state.with_validators(validators)).await;
    let admin = harness.admin().await;
    let path = admin_path("/settings/user-profile");
    let current = harness.get(&path, &admin).await;
    let attributes: Vec<Value> = current.body["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .cloned()
        .chain([json!({
            "name": CODE,
            "validations": [{"type": "custom", "validator": REMOTE}],
        })])
        .collect();
    let configured = harness
        .put(
            &path,
            &admin,
            json!({"attributes": attributes, "groups": current.body["groups"]}),
        )
        .await;
    assert_eq!(configured.status, StatusCode::OK, "{}", configured.body);

    let refused = harness
        .post(
            &admin_path("/users"),
            &admin,
            json!({"username": "jane", "attributes": {CODE: ["xyz"]}}),
        )
        .await;
    assert_eq!(refused.fields(), ["attributes.code"]);
    assert_eq!(refused.body["errors"][0]["code"], NO_X);
    let created = harness
        .post(
            &admin_path("/users"),
            &admin,
            json!({"username": "jane", "attributes": {CODE: ["abc"]}}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let user = admin_path(&format!("/users/{}", created.body["id"].as_str().unwrap()));
    let read = harness.get(&user, &admin).await;
    let updated = harness
        .put_if(
            &user,
            &admin,
            json!({"username": "jane", "attributes": {CODE: ["max"]}}),
            read.etag().unwrap(),
        )
        .await;
    assert_eq!(updated.fields(), ["attributes.code"], "{}", updated.body);

    let imported = |code: &str| {
        json!({
            "version": 1,
            "realm": {"name": REALM},
            "users": [{"username": "joe", "attributes": {CODE: [code]}}],
        })
    };
    let refused = harness
        .post(&admin_path("/imports"), &admin, imported("xyz"))
        .await;
    assert_eq!(
        refused.fields(),
        ["users[0].attributes.code"],
        "{}",
        refused.body
    );
    let accepted = harness
        .post(&admin_path("/imports"), &admin, imported("abc"))
        .await;
    assert_eq!(accepted.status, StatusCode::OK, "{}", accepted.body);
}
