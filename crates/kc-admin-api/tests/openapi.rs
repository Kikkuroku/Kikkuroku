mod common;

use std::collections::BTreeSet;
use std::path::PathBuf;

use axum::http::{Method, StatusCode};
use common::{Harness, REALM, TENANT};
use serde_json::Value;

/// Regenerated with `UPDATE_OPENAPI=1 cargo test -p kc-admin-api --test openapi`.
const COMMITTED: &str = "../../docs/openapi/admin-v1.json";
const UPDATE: &str = "UPDATE_OPENAPI";
const SOME_ID: &str = "0190f6a0-0000-7000-8000-000000000000";

fn committed() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(COMMITTED)
}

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
fn the_committed_document_is_current() {
    let generated = serde_json::to_string_pretty(&kc_admin_api::openapi()).unwrap() + "\n";
    if std::env::var_os(UPDATE).is_some() {
        std::fs::write(committed(), &generated).unwrap();
    }
    let on_disk = std::fs::read_to_string(committed()).unwrap_or_default();
    assert!(
        on_disk == generated,
        "docs/openapi/admin-v1.json is outdated; regenerate it with {UPDATE}=1"
    );
}

#[test]
fn the_document_is_complete() {
    let document = kc_admin_api::openapi();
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
    let document = kc_admin_api::openapi();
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
