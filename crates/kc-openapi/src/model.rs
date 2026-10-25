//! The parts of an OpenAPI 3.1 document the APIs use.

use std::collections::BTreeMap;

use axum::http::Method;
use serde::Serialize;
use serde_json::{Map, Value};

#[derive(Debug, Serialize)]
pub(crate) struct Document {
    pub(crate) openapi: &'static str,
    pub(crate) info: Info,
    pub(crate) paths: BTreeMap<String, PathItem>,
    pub(crate) components: Components,
    pub(crate) security: Vec<BTreeMap<&'static str, Vec<String>>>,
}

#[derive(Debug, Serialize)]
pub(crate) struct Info {
    pub(crate) title: &'static str,
    pub(crate) version: &'static str,
}

#[derive(Debug, Default, Serialize)]
pub(crate) struct PathItem {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) get: Option<Operation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) put: Option<Operation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) post: Option<Operation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) delete: Option<Operation>,
}

impl PathItem {
    /// The item with `operation` as its `method`.
    pub(crate) fn with(self, method: &Method, operation: Operation) -> Self {
        match *method {
            Method::GET => Self {
                get: Some(operation),
                ..self
            },
            Method::PUT => Self {
                put: Some(operation),
                ..self
            },
            Method::POST => Self {
                post: Some(operation),
                ..self
            },
            _ => Self {
                delete: Some(operation),
                ..self
            },
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Operation {
    pub(crate) summary: &'static str,
    pub(crate) tags: Vec<&'static str>,
    /// The `x-…` members stating what the operation requires of its caller.
    #[serde(flatten)]
    pub(crate) extensions: Map<String, Value>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) parameters: Vec<Parameter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) request_body: Option<RequestBody>,
    pub(crate) responses: BTreeMap<String, Response>,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Location {
    Path,
    Query,
    Header,
}

#[derive(Debug, Serialize)]
pub(crate) struct Parameter {
    pub(crate) name: String,
    #[serde(rename = "in")]
    pub(crate) location: Location,
    pub(crate) required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) description: Option<&'static str>,
    pub(crate) schema: Value,
}

#[derive(Debug, Serialize)]
pub(crate) struct RequestBody {
    pub(crate) required: bool,
    pub(crate) content: BTreeMap<&'static str, MediaType>,
}

#[derive(Debug, Serialize)]
pub(crate) struct MediaType {
    pub(crate) schema: Value,
}

#[derive(Debug, Serialize)]
pub(crate) struct Response {
    pub(crate) description: &'static str,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) headers: BTreeMap<&'static str, Header>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) content: BTreeMap<&'static str, MediaType>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct Header {
    pub(crate) description: &'static str,
    pub(crate) schema: Value,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Components {
    pub(crate) schemas: Map<String, Value>,
    pub(crate) security_schemes: BTreeMap<&'static str, SecurityScheme>,
}

/// HTTP authentication with a bearer token.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SecurityScheme {
    #[serde(rename = "type")]
    pub(crate) kind: &'static str,
    pub(crate) scheme: &'static str,
    pub(crate) bearer_format: &'static str,
}
