use kc_admin_api::transfer::{RealmDocument, document_schema};
use serde_json::json;

const DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";
const HASH: &str = "ZBm6rBZP8r7Z7XL4IRpJMhvlwqrv2A7wYRNW1YukXQA";

#[test]
fn the_schema_describes_closed_documents_with_every_member() {
    let schema = document_schema();
    assert_eq!(schema["$schema"], DRAFT_2020_12);
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(schema["required"], json!(["version", "realm"]));
    let document: RealmDocument = serde_json::from_value(json!({
        "$schema": "./realm-document.schema.json",
        "version": 1,
        "realm": {"name": "shop"},
        "settings": {"passwordPolicy": {"minLength": 12}},
        "localization": {"de": {}},
        "clientScopes": [{"name": "billing"}],
        "roles": [{"name": "reader"}],
        "clients": [{"clientId": "web"}],
        "groups": [{"name": "staff"}],
        "users": [{"username": "jane"}],
        "identityProviders": [{"alias": "corp", "config": {"type": "custom", "provider": "x"}}],
        "organizations": [{"alias": "acme", "name": "Acme"}],
        "policies": [{"name": "readers", "rule": {"users": ["jane"]}}],
        "permissions": [{"name": "audit",
                         "grant": {"users": {"targets": "all", "access": ["view"]}},
                         "policies": ["readers"]}],
        "extensions": [{"name": "greeter", "module": HASH}],
        "extensionModules": [{"hash": HASH, "module": "AGFzbQ=="}],
    }))
    .unwrap();
    let members: Vec<String> = serde_json::to_value(&document)
        .unwrap()
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    let described: Vec<String> = schema["properties"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    assert_eq!(members, described);
}
