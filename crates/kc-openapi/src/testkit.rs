//! Answers checked against an OpenAPI document, for the subset of JSON Schema schemars
//! writes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    reason = "test support fails the test by panicking"
)]

use axum::http::{Method, StatusCode};
use serde_json::{Map, Value};

use crate::vocabulary::{openapi, path as syntax, schema_keyword as keyword};

/// Document members besides the schema keywords.
mod member {
    pub(super) const PATHS: &str = "paths";
    pub(super) const RESPONSES: &str = "responses";
    pub(super) const CONTENT: &str = "content";
    pub(super) const ITEMS: &str = "items";
    pub(super) const ADDITIONAL_PROPERTIES: &str = "additionalProperties";
    pub(super) const MIN_LENGTH: &str = "minLength";
    pub(super) const MINIMUM: &str = "minimum";
    pub(super) const MAXIMUM: &str = "maximum";
    pub(super) const UNIQUE_ITEMS: &str = "uniqueItems";
}

/// JSON Schema's instance types.
mod kind {
    pub(super) const OBJECT: &str = "object";
    pub(super) const ARRAY: &str = "array";
    pub(super) const STRING: &str = "string";
    pub(super) const INTEGER: &str = "integer";
    pub(super) const NUMBER: &str = "number";
    pub(super) const BOOLEAN: &str = "boolean";
    pub(super) const NULL: &str = "null";
}

const QUERY: char = '?';

/// An OpenAPI document to check answers against.
#[derive(Debug, Clone)]
pub struct Contract {
    document: Value,
}

impl Contract {
    pub fn new(document: Value) -> Self {
        Self { document }
    }

    /// Checks the answer to `method` at `path` (below the servers, query allowed); paths the
    /// document lacks pass. `empty`: the body was empty.
    ///
    /// # Panics
    ///
    /// When the status is undocumented (`4XX` documents client errors, `5XX` server errors
    /// other than 500), or the body is undocumented or off its schema.
    pub fn check(
        &self,
        method: &Method,
        path: &str,
        status: StatusCode,
        body: &Value,
        empty: bool,
    ) {
        let Some(operation) = self.operation(method, path) else {
            return;
        };
        let responses = &operation[member::RESPONSES];
        let response = responses
            .get(status.as_str())
            .or_else(|| {
                status
                    .is_client_error()
                    .then(|| &responses[openapi::CLIENT_ERRORS])
            })
            .or_else(|| {
                (status.is_server_error() && status != StatusCode::INTERNAL_SERVER_ERROR)
                    .then(|| &responses[openapi::SERVER_ERRORS])
            })
            .filter(|response| !response.is_null())
            .unwrap_or_else(|| {
                panic!("{method} {path} answered the undocumented {status}: {body}")
            });
        let Some(schema) = response[member::CONTENT]
            .as_object()
            .and_then(|content| content.values().next())
            .map(|media| &media[keyword::SCHEMA])
        else {
            assert!(
                empty,
                "{method} {path} answered {status} with an undocumented body: {body}"
            );
            return;
        };
        let errors = self.errors(schema, body, "");
        assert!(
            errors.is_empty(),
            "{method} {path} answered {status} off its schema:\n{}\n{body}",
            errors.join("\n")
        );
    }

    /// The documented operations: method, path template, operation.
    pub fn operations(&self) -> Vec<(Method, &str, &Value)> {
        self.document[member::PATHS]
            .as_object()
            .into_iter()
            .flatten()
            .flat_map(|(template, operations)| {
                operations.as_object().into_iter().flatten().filter_map(
                    move |(method, operation)| {
                        Method::from_bytes(method.to_uppercase().as_bytes())
                            .ok()
                            .map(|method| (method, template.as_str(), operation))
                    },
                )
            })
            .collect()
    }

    /// The operation documented for `method` at the concrete `path`.
    fn operation(&self, method: &Method, path: &str) -> Option<&Value> {
        let path = path.split(QUERY).next().unwrap_or(path);
        self.document[member::PATHS]
            .as_object()?
            .iter()
            .find(|(template, _)| matches(template, path))
            .and_then(|(_, operations)| operations.get(method.as_str().to_lowercase()))
    }

    /// What makes `value` at `at` deviate from `schema`.
    fn errors(&self, schema: &Value, value: &Value, at: &str) -> Vec<String> {
        let fail = |reason: String| vec![format!("{at}: {reason}")];
        match schema {
            Value::Bool(true) => return Vec::new(),
            Value::Bool(false) => return fail("nothing is allowed".to_owned()),
            _ => {}
        }
        if let Some(reference) = schema[keyword::REF].as_str() {
            let name = reference
                .strip_prefix(keyword::REFERENCE_PREFIX)
                .unwrap_or(reference);
            return self.errors(
                &self.document[keyword::COMPONENTS][keyword::SCHEMAS][name],
                value,
                at,
            );
        }
        if !schema[keyword::CONST].is_null() && schema[keyword::CONST] != *value {
            return fail(format!("expected {}", schema[keyword::CONST]));
        }
        if let Some(allowed) = schema[keyword::ENUM].as_array()
            && !allowed.contains(value)
        {
            return fail(format!("not one of {}", schema[keyword::ENUM]));
        }
        if let Some(kinds) = kinds(&schema[keyword::TYPE])
            && !kinds.iter().any(|kind| is(kind, value))
        {
            return fail(format!("not of type {}", schema[keyword::TYPE]));
        }
        let alternatives = |key: &str| {
            schema[key].as_array().map(|subschemas| {
                subschemas
                    .iter()
                    .filter(|subschema| self.errors(subschema, value, at).is_empty())
                    .count()
            })
        };
        if let Some(valid) = alternatives(keyword::ONE_OF)
            && valid != 1
        {
            return fail(format!("matches {valid} of the oneOf alternatives"));
        }
        if alternatives(keyword::ANY_OF) == Some(0) {
            return fail("matches none of the anyOf alternatives".to_owned());
        }
        let all: Vec<String> = schema[keyword::ALL_OF]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|subschema| self.errors(subschema, value, at))
            .collect();
        let own = match value {
            Value::Object(members) => self.object(schema, members, at),
            Value::Array(items) => self.array(schema, items, at),
            Value::Number(number) => bounds(schema, number.as_f64().unwrap_or_default(), at),
            Value::String(text) => schema[member::MIN_LENGTH]
                .as_u64()
                .filter(|min| (text.chars().count() as u64) < *min)
                .map(|min| format!("{at}: shorter than {min}"))
                .into_iter()
                .collect(),
            Value::Bool(_) | Value::Null => Vec::new(),
        };
        all.into_iter().chain(own).collect()
    }

    fn object(&self, schema: &Value, members: &Map<String, Value>, at: &str) -> Vec<String> {
        let properties = schema[keyword::PROPERTIES].as_object();
        let missing = schema[keyword::REQUIRED]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|name| !members.contains_key(*name))
            .map(|name| format!("{at}: missing {name}"));
        let checked = members.iter().flat_map(|(name, value)| {
            let at = [at, syntax::SEPARATOR, name].concat();
            match properties.and_then(|properties| properties.get(name)) {
                Some(property) => self.errors(property, value, &at),
                None => match &schema[member::ADDITIONAL_PROPERTIES] {
                    Value::Bool(false) if properties.is_some() => {
                        vec![format!("{at}: unexpected")]
                    }
                    Value::Object(_) => {
                        self.errors(&schema[member::ADDITIONAL_PROPERTIES], value, &at)
                    }
                    _ => Vec::new(),
                },
            }
        });
        missing.chain(checked).collect()
    }

    fn array(&self, schema: &Value, items: &[Value], at: &str) -> Vec<String> {
        let repeated = (schema[member::UNIQUE_ITEMS] == true)
            .then(|| {
                items
                    .iter()
                    .enumerate()
                    .any(|(index, item)| items[..index].contains(item))
            })
            .filter(|repeated| *repeated)
            .map(|_| format!("{at}: repeated items"));
        let checked = items.iter().enumerate().flat_map(|(index, item)| {
            let at = [at, syntax::SEPARATOR, &index.to_string()].concat();
            self.errors(&schema[member::ITEMS], item, &at)
        });
        repeated.into_iter().chain(checked).collect()
    }
}

/// Whether the concrete `path` fits `template`.
fn matches(template: &str, path: &str) -> bool {
    let mut actual = path.split(syntax::SEPARATOR);
    for expected in template.split(syntax::SEPARATOR) {
        if expected.starts_with(syntax::REST_OPEN) {
            return actual.next().is_some();
        }
        match actual.next() {
            Some(segment) if expected.starts_with(syntax::OPEN) || expected == segment => {}
            _ => return false,
        }
    }
    actual.next().is_none()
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
        kind::OBJECT => value.is_object(),
        kind::ARRAY => value.is_array(),
        kind::STRING => value.is_string(),
        kind::INTEGER => value.is_i64() || value.is_u64(),
        kind::NUMBER => value.is_number(),
        kind::BOOLEAN => value.is_boolean(),
        kind::NULL => value.is_null(),
        _ => false,
    }
}

fn bounds(schema: &Value, number: f64, at: &str) -> Vec<String> {
    let below = schema[member::MINIMUM]
        .as_f64()
        .filter(|min| number < *min)
        .map(|min| format!("{at}: below {min}"));
    let above = schema[member::MAXIMUM]
        .as_f64()
        .filter(|max| number > *max)
        .map(|max| format!("{at}: above {max}"));
    below.into_iter().chain(above).collect()
}
