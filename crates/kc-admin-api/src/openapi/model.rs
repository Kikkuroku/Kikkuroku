//! The parts of an OpenAPI 3.1 document the admin API uses.

use std::collections::BTreeMap;

use axum::http::Method;
use serde::Serialize;
use serde_json::{Map, Value};

use crate::request::Addressing;

#[derive(Debug, Serialize)]
pub(super) struct Document {
    pub(super) openapi: &'static str,
    pub(super) info: Info,
    pub(super) paths: BTreeMap<String, PathItem>,
    pub(super) components: Components,
    pub(super) security: Vec<BTreeMap<&'static str, Vec<String>>>,
}

#[derive(Debug, Serialize)]
pub(super) struct Info {
    pub(super) title: &'static str,
    pub(super) version: &'static str,
}

#[derive(Debug, Default, Serialize)]
pub(super) struct PathItem {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) get: Option<Operation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) put: Option<Operation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) post: Option<Operation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) delete: Option<Operation>,
}

impl PathItem {
    /// The item with `operation` as its `method`.
    pub(super) fn with(self, method: &Method, operation: Operation) -> Self {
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
pub(super) struct Operation {
    pub(super) summary: &'static str,
    pub(super) tags: Vec<&'static str>,
    /// The `realm-management` roles that together allow the operation (`realm-admin` always
    /// does).
    #[serde(rename = "x-required-roles")]
    pub(super) required_roles: Vec<&'static str>,
    /// Whose tokens reach the operation.
    #[serde(rename = "x-addressing")]
    pub(super) addressing: Addressing,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) parameters: Vec<Parameter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) request_body: Option<RequestBody>,
    pub(super) responses: BTreeMap<String, Response>,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Location {
    Path,
    Query,
    Header,
}

#[derive(Debug, Serialize)]
pub(super) struct Parameter {
    pub(super) name: String,
    #[serde(rename = "in")]
    pub(super) location: Location,
    pub(super) required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) description: Option<&'static str>,
    pub(super) schema: Value,
}

#[derive(Debug, Serialize)]
pub(super) struct RequestBody {
    pub(super) required: bool,
    pub(super) content: BTreeMap<&'static str, MediaType>,
}

#[derive(Debug, Serialize)]
pub(super) struct MediaType {
    pub(super) schema: Value,
}

#[derive(Debug, Serialize)]
pub(super) struct Response {
    pub(super) description: &'static str,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) headers: BTreeMap<&'static str, Header>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) content: BTreeMap<&'static str, MediaType>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct Header {
    pub(super) description: &'static str,
    pub(super) schema: Value,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Components {
    pub(super) schemas: Map<String, Value>,
    pub(super) security_schemes: BTreeMap<&'static str, SecurityScheme>,
}

/// HTTP authentication with a bearer token.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SecurityScheme {
    #[serde(rename = "type")]
    pub(super) kind: &'static str,
    pub(super) scheme: &'static str,
    pub(super) bearer_format: &'static str,
}
