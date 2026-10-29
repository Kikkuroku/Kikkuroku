use crate::common::{Harness, REALM, TENANT, admin_path};
use axum::http::StatusCode;
use kc_model::vocabulary::management;
use kc_model::{
    ClaimType, Client, ClientId, ClientScope, HardcodedClaim, MapperContainer, Mapping, RoleId,
    ScopeContainer,
};
use serde_json::{Value, json};

async fn created_id(harness: &Harness, admin: &str, path: &str, body: Value) -> String {
    let created = harness.post(&admin_path(path), admin, body).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    created.body["id"].as_str().unwrap().to_owned()
}

async fn create_client(harness: &Harness, admin: &str) -> String {
    created_id(
        harness,
        admin,
        "/clients",
        json!({"clientId": "web", "oidc": {"redirectUris": ["https://app.example.com/cb"]}}),
    )
    .await
}

async fn record_admin_events(harness: &Harness, admin: &str) {
    let enabled = harness
        .put(
            &admin_path("/settings/events"),
            admin,
            json!({"adminEvents": {"includeRepresentation": true}}),
        )
        .await;
    assert_eq!(enabled.status, StatusCode::OK, "{}", enabled.body);
}

/// `(operation, resourcePath)` of the realm's admin events of `resource`, oldest first.
async fn admin_events(harness: &Harness, admin: &str, resource: &str) -> Vec<(String, String)> {
    let events = harness
        .get(
            &admin_path(&format!("/admin-events?resource={resource}")),
            admin,
        )
        .await;
    assert_eq!(events.status, StatusCode::OK, "{}", events.body);
    events.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .rev()
        .map(|event| {
            (
                event["operation"].as_str().unwrap().to_owned(),
                event["resourcePath"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

async fn stored_client(harness: &Harness, id: &str) -> Client {
    let tenant = harness.find_tenant(TENANT).await;
    let realm = harness.realm(TENANT, REALM).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    tx.clients()
        .get(realm.context(), id.parse().unwrap())
        .await
        .unwrap()
        .unwrap()
}

async fn stored_scope(harness: &Harness, id: &str) -> ClientScope {
    let tenant = harness.find_tenant(TENANT).await;
    let realm = harness.realm(TENANT, REALM).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    tx.client_scopes()
        .get(realm.context(), id.parse().unwrap())
        .await
        .unwrap()
        .unwrap()
}

fn mapper_names(listed: &Value) -> Vec<&str> {
    listed
        .as_array()
        .unwrap()
        .iter()
        .map(|mapper| mapper["name"].as_str().unwrap())
        .collect()
}

fn hardcoded(value: &str) -> Value {
    json!({"type": "hardcoded", "value": value, "claim": {"path": "tier"}})
}

#[tokio::test]
async fn client_mappers_are_created_replaced_and_deleted() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    record_admin_events(&harness, &admin).await;
    let client = create_client(&harness, &admin).await;
    let tier = admin_path(&format!("/clients/{client}/protocol-mappers/tier"));

    let created = harness
        .put(&tier, &admin, json!({"mapping": hardcoded("gold")}))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(
        created.body,
        json!({
            "name": "tier",
            "mapping": {"type": "hardcoded", "value": "gold",
                        "claim": {"path": "tier", "type": "string", "multivalued": false}},
            "targets": ["id_token", "access_token", "user_info", "introspection"],
        })
    );
    let replaced = harness
        .put(
            &tier,
            &admin,
            json!({"name": "ignored", "mapping": hardcoded("silver"), "targets": ["access_token"]}),
        )
        .await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.body);
    assert_eq!(replaced.body["name"], "tier");
    let read = harness.get(&tier, &admin).await;
    assert_eq!(read.body["mapping"]["value"], "silver");
    assert_eq!(read.body["targets"], json!(["access_token"]));

    let stored = stored_client(&harness, &client).await;
    let Mapping::Hardcoded(HardcodedClaim { value, claim }) =
        &stored.protocol_mappers()["tier"].mapping
    else {
        panic!("expected a hardcoded claim");
    };
    assert_eq!(
        (value.as_str(), claim.claim_type),
        ("silver", ClaimType::String)
    );

    let deleted = harness.delete(&tier, &admin).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    for gone in [
        harness.delete(&tier, &admin).await,
        harness.get(&tier, &admin).await,
    ] {
        assert_eq!(gone.status, StatusCode::NOT_FOUND);
    }
    let path = format!("clients/{client}/protocol-mappers/tier");
    assert_eq!(
        admin_events(&harness, &admin, "protocol_mapper").await,
        [
            ("create".to_owned(), path.clone()),
            ("update".to_owned(), path.clone()),
            ("delete".to_owned(), path),
        ]
    );
}

#[tokio::test]
async fn mapper_references_must_resolve_in_the_realm() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let client = create_client(&harness, &admin).await;
    let audience = admin_path(&format!("/clients/{client}/protocol-mappers/audience"));

    let unknown_role = harness
        .put(
            &audience,
            &admin,
            json!({"mapping": {"type": "hardcoded_role", "role": RoleId::generate()}}),
        )
        .await;
    assert_eq!(unknown_role.status, StatusCode::BAD_REQUEST);
    assert_eq!(unknown_role.fields(), ["mapping.role"]);
    let unknown_client = harness
        .put(
            &audience,
            &admin,
            json!({"mapping": {"type": "client_audience", "client": ClientId::generate()}}),
        )
        .await;
    assert_eq!(unknown_client.fields(), ["mapping.client"]);
    let malformed = harness
        .put(
            &audience,
            &admin,
            json!({"mapping": {"type": "realm_roles", "claim": "a..b"}}),
        )
        .await;
    assert_eq!(malformed.status, StatusCode::BAD_REQUEST);

    let known = harness
        .put(
            &audience,
            &admin,
            json!({"mapping": {"type": "client_audience", "client": client}}),
        )
        .await;
    assert_eq!(known.status, StatusCode::CREATED, "{}", known.body);
}

#[tokio::test]
async fn client_viewers_read_mappers_but_cannot_change_them() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let client = create_client(&harness, &admin).await;
    let mappers = admin_path(&format!("/clients/{client}/protocol-mappers"));
    for name in ["tier", "plan"] {
        harness
            .put(
                &format!("{mappers}/{name}"),
                &admin,
                json!({"mapping": hardcoded(name)}),
            )
            .await;
    }

    let viewer = harness
        .token(TENANT, REALM, &[management::role::VIEW_CLIENTS])
        .await;
    let listed = harness.get(&mappers, &viewer).await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(mapper_names(&listed.body), ["plan", "tier"]);
    let forbidden = harness.delete(&format!("{mappers}/tier"), &viewer).await;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn client_scopes_carry_mappers() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let scope = created_id(
        &harness,
        &admin,
        "/client-scopes",
        json!({"name": "billing"}),
    )
    .await;
    let mappers = admin_path(&format!("/client-scopes/{scope}/protocol-mappers"));

    let plan = harness
        .put(
            &format!("{mappers}/plan"),
            &admin,
            json!({"mapping": {"type": "user_attribute", "attribute": "plan",
                               "claim": {"path": "billing.plan"}}}),
        )
        .await;
    assert_eq!(plan.status, StatusCode::CREATED, "{}", plan.body);
    let listed = harness.get(&mappers, &admin).await;
    assert_eq!(mapper_names(&listed.body), ["plan"]);
    assert_eq!(listed.body[0]["mapping"]["claim"]["path"], "billing.plan");
    let stored = stored_scope(&harness, &scope).await;
    assert!(stored.protocol_mappers().contains_key("plan"));
}

#[tokio::test]
async fn scope_mappings_are_added_and_removed_on_clients_and_client_scopes() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    record_admin_events(&harness, &admin).await;
    let reader = created_id(&harness, &admin, "/roles", json!({"name": "reader"})).await;
    let scope = created_id(
        &harness,
        &admin,
        "/client-scopes",
        json!({"name": "billing"}),
    )
    .await;
    let client = create_client(&harness, &admin).await;

    for owner in [
        format!("client-scopes/{scope}"),
        format!("clients/{client}"),
    ] {
        let mappings = admin_path(&format!("/{owner}/scope-mappings"));
        let mapped = harness
            .put(&format!("{mappings}/{reader}"), &admin, Value::Null)
            .await;
        assert_eq!(mapped.status, StatusCode::NO_CONTENT, "{}", mapped.body);
        let listed = harness.get(&mappings, &admin).await;
        assert_eq!(listed.body[0]["name"], "reader");
        let unknown = format!("{mappings}/{}", RoleId::generate());
        assert_eq!(
            harness.put(&unknown, &admin, Value::Null).await.status,
            StatusCode::NOT_FOUND
        );
    }
    let reader_id: RoleId = reader.parse().unwrap();
    assert!(
        stored_scope(&harness, &scope)
            .await
            .scope_mappings()
            .contains(&reader_id)
    );
    assert!(
        stored_client(&harness, &client)
            .await
            .scope_mappings()
            .contains(&reader_id)
    );

    let mapping = admin_path(&format!("/client-scopes/{scope}/scope-mappings/{reader}"));
    assert_eq!(
        harness.delete(&mapping, &admin).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        harness.delete(&mapping, &admin).await.status,
        StatusCode::NOT_FOUND
    );
    assert!(
        stored_scope(&harness, &scope)
            .await
            .scope_mappings()
            .is_empty()
    );

    let path = |owner: &str| format!("{owner}/scope-mappings/{reader}");
    assert_eq!(
        admin_events(&harness, &admin, "scope_mapping").await,
        [
            ("create".to_owned(), path(&format!("client-scopes/{scope}"))),
            ("create".to_owned(), path(&format!("clients/{client}"))),
            ("delete".to_owned(), path(&format!("client-scopes/{scope}"))),
        ]
    );
}

#[tokio::test]
async fn saml_attributes_go_to_saml_assertions() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let id = created_id(
        &harness,
        &admin,
        "/clients",
        json!({
            "clientId": "https://sp.example/metadata",
            "saml": {"assertionConsumers": {"post": "https://sp.example/acs"}},
        }),
    )
    .await;
    let mappers = |name: &str| admin_path(&format!("/clients/{id}/protocol-mappers/{name}"));
    let attribute = json!({
        "type": "saml_attribute",
        "value": {"source": "groups", "fullPath": true},
        "attribute": {"name": "memberOf", "friendlyName": "Groups", "values": "attribute_per_value"},
    });
    let created = harness
        .put(&mappers("groups"), &admin, json!({"mapping": attribute}))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["targets"], json!(["saml_assertion"]));
    assert_eq!(
        created.body["mapping"]["attribute"],
        json!({
            "name": "memberOf",
            "friendlyName": "Groups",
            "nameFormat": "basic",
            "values": "attribute_per_value",
        })
    );

    let refusals = [
        (
            json!({"mapping": attribute, "targets": ["access_token"]}),
            "targets",
        ),
        (
            json!({"mapping": {"type": "subject"}, "targets": ["saml_assertion"]}),
            "targets",
        ),
        (
            json!({"mapping": {"type": "saml_attribute", "value": {"source": "roles"},
                               "attribute": {"name": ""}}}),
            "mapping.attribute.name",
        ),
    ];
    for (body, field) in refusals {
        let refused = harness.put(&mappers("refused"), &admin, body.clone()).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(refused.fields(), [field], "{body}");
    }
    let role = harness
        .post(&admin_path("/roles"), &admin, json!({"name": "agent"}))
        .await;
    assert_eq!(role.status, StatusCode::CREATED, "{}", role.body);
    let renamed = harness
        .put(
            &mappers("rename"),
            &admin,
            json!({
                "mapping": {"type": "role_rename", "role": role.body["id"], "name": "operator"},
                "targets": ["access_token", "saml_assertion"],
            }),
        )
        .await;
    assert_eq!(renamed.status, StatusCode::CREATED, "{}", renamed.body);
}
