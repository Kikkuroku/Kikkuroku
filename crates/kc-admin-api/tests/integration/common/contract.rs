//! Responses checked against the OpenAPI document: every status an operation answers with is
//! documented, and every body matches its schema.

use std::sync::LazyLock;

use axum::http::{Method, StatusCode};
use serde_json::Value;

static DOCUMENT: LazyLock<Value> = LazyLock::new(kc_admin_api::openapi);

const TENANT_PREFIX: &str = "/t/";
const CLIENT_ERRORS: &str = "4XX";
const REFERENCE_PREFIX: &str = "#/components/schemas/";

/// Panics unless the answer `status`/`body` to `method path` is one the document describes.
pub fn check(method: &Method, path: &str, status: StatusCode, body: &Value, empty: bool) {
    let Some(operation) = operation(method, path) else {
        return;
    };
    let responses = &operation["responses"];
    let response = responses
        .get(status.as_str())
        .or_else(|| status.is_client_error().then(|| &responses[CLIENT_ERRORS]))
        .filter(|response| !response.is_null())
        .unwrap_or_else(|| panic!("{method} {path} answered the undocumented {status}: {body}"));
    let Some(schema) = response["content"]
        .as_object()
        .and_then(|content| content.values().next())
        .map(|media| &media["schema"])
    else {
        assert!(
            empty,
            "{method} {path} answered {status} with an undocumented body: {body}"
        );
        return;
    };
    let errors = errors(schema, body, "");
    assert!(
        errors.is_empty(),
        "{method} {path} answered {status} off its schema:\n{}\n{body}",
        errors.join("\n")
    );
}

/// The operation documented for `method` at the concrete `path`.
fn operation(method: &Method, path: &str) -> Option<&'static Value> {
    let path = path.split('?').next().unwrap_or(path);
    let path = path
        .strip_prefix(TENANT_PREFIX)
        .and_then(|rest| rest.split_once('/'))
        .map_or(path.to_owned(), |(_, rest)| format!("/{rest}"));
    DOCUMENT["paths"]
        .as_object()?
        .iter()
        .find(|(template, _)| matches(template, &path))
        .and_then(|(_, operations)| operations.get(method.as_str().to_lowercase()))
}

fn matches(template: &str, path: &str) -> bool {
    let mut actual = path.split('/');
    for expected in template.split('/') {
        if expected.starts_with("{*") {
            return actual.next().is_some();
        }
        match actual.next() {
            Some(segment) if expected.starts_with('{') || expected == segment => {}
            _ => return false,
        }
    }
    actual.next().is_none()
}

/// What makes `value` at `at` deviate from `schema`.
fn errors(schema: &Value, value: &Value, at: &str) -> Vec<String> {
    let fail = |reason: String| vec![format!("{at}: {reason}")];
    match schema {
        Value::Bool(true) => return Vec::new(),
        Value::Bool(false) => return fail("nothing is allowed".to_owned()),
        _ => {}
    }
    if let Some(reference) = schema["$ref"].as_str() {
        let name = reference
            .strip_prefix(REFERENCE_PREFIX)
            .unwrap_or(reference);
        return errors(&DOCUMENT["components"]["schemas"][name], value, at);
    }
    if !schema["const"].is_null() && schema["const"] != *value {
        return fail(format!("expected {}", schema["const"]));
    }
    if let Some(allowed) = schema["enum"].as_array()
        && !allowed.contains(value)
    {
        return fail(format!("not one of {}", schema["enum"]));
    }
    if let Some(kinds) = kinds(&schema["type"])
        && !kinds.iter().any(|kind| is(kind, value))
    {
        return fail(format!("not of type {}", schema["type"]));
    }
    let alternatives = |key: &str| {
        schema[key].as_array().map(|subschemas| {
            subschemas
                .iter()
                .filter(|subschema| errors(subschema, value, at).is_empty())
                .count()
        })
    };
    if let Some(valid) = alternatives("oneOf")
        && valid != 1
    {
        return fail(format!("matches {valid} of the oneOf alternatives"));
    }
    if alternatives("anyOf") == Some(0) {
        return fail("matches none of the anyOf alternatives".to_owned());
    }
    let all: Vec<String> = schema["allOf"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|subschema| errors(subschema, value, at))
        .collect();
    match value {
        Value::Object(members) => all.into_iter().chain(object(schema, members, at)).collect(),
        Value::Array(items) => all.into_iter().chain(array(schema, items, at)).collect(),
        Value::Number(number) => all
            .into_iter()
            .chain(bounds(schema, number.as_f64().unwrap_or_default(), at))
            .collect(),
        Value::String(text) => all
            .into_iter()
            .chain(
                schema["minLength"]
                    .as_u64()
                    .filter(|min| (text.chars().count() as u64) < *min)
                    .map(|min| format!("{at}: shorter than {min}")),
            )
            .collect(),
        Value::Bool(_) | Value::Null => all,
    }
}

fn kinds(kind: &Value) -> Option<Vec<&str>> {
    match kind {
        Value::String(kind) => Some(vec![kind]),
        Value::Array(kinds) => Some(kinds.iter().filter_map(Value::as_str).collect()),
        _ => None,
    }
}

fn is(kind: &str, value: &Value) -> bool {
    match kind {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "integer" => value.is_i64() || value.is_u64(),
        "number" => value.is_number(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        _ => false,
    }
}

fn object(schema: &Value, members: &serde_json::Map<String, Value>, at: &str) -> Vec<String> {
    let properties = schema["properties"].as_object();
    let missing = schema["required"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|name| !members.contains_key(*name))
        .map(|name| format!("{at}: missing {name}"));
    let checked = members.iter().flat_map(|(name, value)| {
        let at = format!("{at}/{name}");
        match properties.and_then(|properties| properties.get(name)) {
            Some(property) => errors(property, value, &at),
            None => match &schema["additionalProperties"] {
                Value::Bool(false) if properties.is_some() => vec![format!("{at}: unexpected")],
                Value::Object(_) => errors(&schema["additionalProperties"], value, &at),
                _ => Vec::new(),
            },
        }
    });
    missing.chain(checked).collect()
}

fn array(schema: &Value, items: &[Value], at: &str) -> Vec<String> {
    let repeated = (schema["uniqueItems"] == true)
        .then(|| {
            items
                .iter()
                .enumerate()
                .any(|(index, item)| items[..index].contains(item))
        })
        .filter(|repeated| *repeated)
        .map(|_| format!("{at}: repeated items"));
    let checked = items
        .iter()
        .enumerate()
        .flat_map(|(index, item)| errors(&schema["items"], item, &format!("{at}/{index}")));
    repeated.into_iter().chain(checked).collect()
}

fn bounds(schema: &Value, number: f64, at: &str) -> Vec<String> {
    let below = schema["minimum"]
        .as_f64()
        .filter(|min| number < *min)
        .map(|min| format!("{at}: below {min}"));
    let above = schema["maximum"]
        .as_f64()
        .filter(|max| number > *max)
        .map(|max| format!("{at}: above {max}"));
    below.into_iter().chain(above).collect()
}
