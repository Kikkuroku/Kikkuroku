use std::collections::BTreeSet;

use crate::common::{Harness, REALM, TENANT};
use axum::http::{Method, StatusCode};
use serde_json::Value;

const SOME_ID: &str = "0190f6a0-0000-7000-8000-000000000000";

fn operations(document: &Value) -> Vec<(String, Method, Value)> {
    document["paths"]
        .as_object()
        .unwrap()
        .iter()
        .flat_map(|(path, item)| {
            item.as_object()
                .unwrap()
                .iter()
                .map(move |(method, operation)| {
                    (
                        path.clone(),
                        method.to_uppercase().parse().unwrap(),
                        operation.clone(),
                    )
                })
        })
        .collect()
}

/// `path` with every parameter filled in: ids with a UUID, the realm with an existing one.
fn concrete(path: &str, operation: &Value) -> String {
    let ids: BTreeSet<&str> = operation["parameters"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|parameter| parameter["schema"]["format"] == "uuid")
        .filter_map(|parameter| parameter["name"].as_str())
        .collect();
    let filled = path
        .split('/')
        .map(
            |segment| match segment.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                Some("realm") => REALM.to_owned(),
                Some(name) if ids.contains(name) => SOME_ID.to_owned(),
                Some(_) => "x".to_owned(),
                None => segment.to_owned(),
            },
        )
        .collect::<Vec<_>>()
        .join("/");
    format!("/t/{TENANT}{filled}")
}

#[test]
fn the_document_is_complete() {
    let document = kc_admin_api::openapi().unwrap();
    let text = document.to_string();
    let schemas = document["components"]["schemas"].as_object().unwrap();
    let dangling: Vec<&str> = text
        .match_indices("#/components/schemas/")
        .map(|(at, prefix)| {
            let rest = &text[at + prefix.len()..];
            &rest[..rest.find('"').unwrap()]
        })
        .filter(|name| !schemas.contains_key(*name))
        .collect();
    assert_eq!(dangling, Vec::<&str>::new());
    for (path, method, operation) in operations(&document) {
        let declared: BTreeSet<&str> = operation["parameters"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|parameter| parameter["in"] == "path")
            .filter_map(|parameter| parameter["name"].as_str())
            .collect();
        let captured: BTreeSet<&str> = path
            .split('/')
            .filter_map(|segment| segment.strip_prefix('{')?.strip_suffix('}'))
            .collect();
        assert_eq!(declared, captured, "{method} {path}");
        assert!(operation["summary"].is_string(), "{method} {path}");
        let succeeds = operation["responses"]
            .as_object()
            .unwrap()
            .keys()
            .any(|status| status.starts_with('2'));
        assert!(succeeds, "{method} {path} has no success response");
    }
}

#[tokio::test]
async fn every_documented_operation_is_routed() {
    let harness = Harness::new().await;
    let document = kc_admin_api::openapi().unwrap();
    let operations = operations(&document);
    assert!(operations.len() > 100, "{}", operations.len());
    for (path, method, operation) in operations {
        let uri = concrete(&path, &operation);
        let answered = harness.send(method.clone(), &uri, None, None).await;
        assert_eq!(
            answered.status,
            StatusCode::UNAUTHORIZED,
            "{method} {uri}: {}",
            answered.body
        );
    }
}

/// Every `oneOf` of the document, by where it is.
fn unions(value: &Value, at: &str) -> Vec<(String, Value)> {
    match value {
        Value::Object(members) => members
            .get("oneOf")
            .map(|_| (at.to_owned(), value.clone()))
            .into_iter()
            .chain(
                members
                    .iter()
                    .flat_map(|(name, member)| unions(member, &format!("{at}/{name}"))),
            )
            .collect(),
        Value::Array(items) => items
            .iter()
            .enumerate()
            .flat_map(|(index, item)| unions(item, &format!("{at}/{index}")))
            .collect(),
        _ => Vec::new(),
    }
}

#[test]
fn the_document_suits_client_generators() {
    let document = kc_admin_api::openapi().unwrap();
    assert!(!document.to_string().contains("\"anyOf\""));
    let schemas = document["components"]["schemas"].as_object().unwrap();
    for (at, union) in unions(&document, "") {
        let alternatives = union["oneOf"].as_array().unwrap();
        assert!(
            alternatives
                .iter()
                .any(|alternative| alternative.get("const").is_none()
                    && alternative.get("enum").is_none()),
            "{at}: a union of constants instead of a closed enum"
        );
        if let Some(discriminator) = union.get("discriminator") {
            let mapping = discriminator["mapping"].as_object().unwrap();
            assert_eq!(mapping.len(), alternatives.len(), "{at}");
            for target in mapping.values() {
                let name = target
                    .as_str()
                    .unwrap()
                    .trim_start_matches("#/components/schemas/");
                assert!(schemas.contains_key(name), "{at}: {name} is missing");
            }
        }
    }
    assert_eq!(
        document["components"]["schemas"]["IdpMappingRoleIdGroupId"]["discriminator"]["propertyName"],
        "type"
    );
    assert_eq!(
        document["components"]["schemas"]["AccessTokenFormatRepresentation"]["enum"],
        serde_json::json!(["full", "lightweight"])
    );
    for (_, operation) in operations(&document)
        .into_iter()
        .map(|(path, _, operation)| (path, operation))
    {
        let responses = operation["responses"].as_object().unwrap();
        assert!(responses.contains_key("4XX") && responses.contains_key("5XX"));
    }
}
