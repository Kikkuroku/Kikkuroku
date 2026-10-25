//! The OpenAPI 3.1 document of the admin API, assembled from the operations its routes are
//! registered with. Schemas are JSON Schema 2020-12, OpenAPI 3.1's own dialect.

mod model;
mod shape;

use std::collections::BTreeMap;

use axum::http::Method;
use axum::http::header::{ETAG, IF_MATCH};
use schemars::generate::SchemaSettings;
use schemars::{Schema, SchemaGenerator};
use serde_json::Value;

use crate::auth::AdminRole;

use self::model::{
    Components, Document, Header, Info, Location, MediaType, Operation, Parameter, PathItem,
    RequestBody, Response, SecurityScheme,
};
use crate::api::{self, Media, SchemaOf};
use crate::error::Problem;
use crate::vocabulary::{capture, media_type, openapi};

/// The path captures that hold ids.
const ID_CAPTURES: [&str; 18] = [
    capture::CLIENT,
    capture::SCOPE,
    capture::ROLE,
    capture::COMPOSITE,
    capture::SUPERVISED,
    capture::IDENTITY_PROVIDER,
    capture::IDENTITY_PROVIDER_MAPPER,
    capture::GROUP,
    capture::USER,
    capture::CREDENTIAL,
    capture::SESSION,
    capture::KEY,
    capture::FLOW,
    capture::ORGANIZATION,
    capture::INVITATION,
    capture::ACCESS,
    capture::POLICY,
    capture::PERMISSION,
];

/// The document describing `operations`.
pub(crate) fn document(operations: &[api::Operation]) -> Value {
    let mut generator = SchemaSettings::draft2020_12()
        .with(|settings| settings.definitions_path = openapi::DEFINITIONS.into())
        .into_generator();
    let problem = generator.subschema_for::<Problem<'static>>().to_value();
    let paths = operations
        .iter()
        .fold(BTreeMap::<String, PathItem>::new(), |paths, operation| {
            let described = described(operation, &mut generator, &problem);
            with_operation(paths, &operation.path, &operation.method, described)
        });
    let document = Document {
        openapi: openapi::VERSION,
        info: Info {
            title: openapi::TITLE,
            version: openapi::API_VERSION,
        },
        paths,
        components: Components {
            schemas: generator.take_definitions(true),
            security_schemes: BTreeMap::from([(
                openapi::BEARER,
                SecurityScheme {
                    kind: openapi::HTTP,
                    scheme: openapi::BEARER,
                    bearer_format: openapi::JWT,
                },
            )]),
        },
        security: vec![BTreeMap::from([(openapi::BEARER, Vec::new())])],
    };
    shape::for_generators(serde_json::to_value(document).expect("OpenAPI documents serialize"))
}

fn with_operation(
    paths: BTreeMap<String, PathItem>,
    path: &str,
    method: &Method,
    operation: Operation,
) -> BTreeMap<String, PathItem> {
    let key = document_path(path);
    let mut paths = paths;
    let item = paths
        .remove(&key)
        .unwrap_or_default()
        .with(method, operation);
    paths.insert(key, item);
    paths
}

/// The route path as OpenAPI writes it: `{*path}` becomes `{path}`.
fn document_path(path: &str) -> String {
    path.replace(capture::REST_OPEN, capture::OPEN)
}

fn described(
    operation: &api::Operation,
    generator: &mut SchemaGenerator,
    problem: &Value,
) -> Operation {
    let doc = &operation.doc;
    let changes = operation.method != Method::GET;
    let if_match = (doc.versioned && changes).then(|| Parameter {
        name: IF_MATCH.as_str().to_owned(),
        location: Location::Header,
        required: false,
        description: Some(openapi::IF_MATCH_DESCRIPTION),
        schema: serde_json::json!({ openapi::TYPE: openapi::STRING }),
    });
    let parameters = path_parameters(&operation.path)
        .chain(doc.query.iter().flat_map(|query| query_parameters(*query)))
        .chain(if_match)
        .collect();
    let etag = |status: &axum::http::StatusCode| {
        (doc.versioned && status.is_success())
            .then(|| {
                (
                    ETAG.as_str(),
                    Header {
                        description: openapi::ETAG_DESCRIPTION,
                        schema: serde_json::json!({ openapi::TYPE: openapi::STRING }),
                    },
                )
            })
            .into_iter()
            .collect()
    };
    let request_body = doc.body.map(|(body, media)| RequestBody {
        required: true,
        content: content(media, &body(generator).to_value()),
    });
    let responses = doc
        .responses
        .iter()
        .map(|(status, schema)| {
            let content = schema
                .map(|(schema, media)| content(media, &schema(generator).to_value()))
                .unwrap_or_default();
            (
                status.as_str().to_owned(),
                Response {
                    description: status.canonical_reason().unwrap_or_default(),
                    headers: etag(status),
                    content,
                },
            )
        })
        .chain(
            [openapi::CLIENT_ERRORS, openapi::SERVER_ERRORS].map(|errors| {
                (
                    errors.to_owned(),
                    Response {
                        description: openapi::PROBLEM_DESCRIPTION,
                        headers: BTreeMap::new(),
                        content: BTreeMap::from([(
                            media_type::PROBLEM_JSON,
                            MediaType {
                                schema: problem.clone(),
                            },
                        )]),
                    },
                )
            }),
        )
        .collect();
    Operation {
        summary: doc.summary,
        tags: vec![operation.tag],
        required_roles: operation
            .requirement
            .actions
            .iter()
            .map(|action| AdminRole::least_granting(*action).name())
            .collect(),
        addressing: operation.requirement.addressing,
        parameters,
        request_body,
        responses,
    }
}

fn content(media: Media, schema: &Value) -> BTreeMap<&'static str, MediaType> {
    media
        .types()
        .iter()
        .map(|media_type| {
            let schema = schema.clone();
            (*media_type, MediaType { schema })
        })
        .collect()
}

/// The captures of `path`; ids are UUIDs.
fn path_parameters(path: &str) -> impl Iterator<Item = Parameter> + '_ {
    path.split(crate::vocabulary::separator::PATH)
        .filter(|segment| segment.starts_with(capture::OPEN))
        .map(|segment| {
            let name = segment
                .trim_start_matches(capture::REST_OPEN)
                .trim_start_matches(capture::OPEN)
                .trim_end_matches(capture::CLOSE)
                .to_owned();
            let schema = if ID_CAPTURES.contains(&segment) {
                serde_json::json!({ openapi::TYPE: openapi::STRING, openapi::FORMAT: openapi::UUID })
            } else {
                serde_json::json!({ openapi::TYPE: openapi::STRING })
            };
            Parameter {
                name,
                location: Location::Path,
                required: true,
                description: None,
                schema,
            }
        })
}

/// The members of the query type as parameters.
fn query_parameters(query: SchemaOf) -> Vec<Parameter> {
    let mut inline = SchemaSettings::draft2020_12()
        .with(|settings| settings.inline_subschemas = true)
        .into_generator();
    let schema: Schema = query(&mut inline);
    let required: Vec<&str> = schema
        .get(openapi::REQUIRED)
        .and_then(Value::as_array)
        .map(|names| names.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    schema
        .get(openapi::PROPERTIES)
        .and_then(Value::as_object)
        .map(|properties| {
            properties
                .iter()
                .map(|(name, schema)| Parameter {
                    name: name.clone(),
                    location: Location::Query,
                    required: required.contains(&name.as_str()),
                    description: None,
                    schema: schema.clone(),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// A page showing the document at `document_url` with Swagger UI, loaded from a CDN with
/// subresource integrity.
pub fn swagger_ui(document_url: &str) -> String {
    let url = Value::from(document_url).to_string();
    include_str!("swagger-ui.html").replace(openapi::DOCUMENT_URL_MARKER, &url)
}

#[cfg(test)]
mod tests;
