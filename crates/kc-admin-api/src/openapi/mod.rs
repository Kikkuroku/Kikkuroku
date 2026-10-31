//! The OpenAPI 3.1 document of the admin API, assembled from the operations its routes are
//! registered with.

use kc_openapi::{Operation, Spec};
use schemars::{Schema, SchemaGenerator};
use serde_json::Value;

use crate::api::Requirement;
use crate::error::Problem;
use crate::vocabulary::{capture, openapi};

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

fn problem(generator: &mut SchemaGenerator) -> Schema {
    generator.subschema_for::<Problem<'static>>()
}

const SPEC: Spec = Spec {
    title: openapi::TITLE,
    version: openapi::API_VERSION,
    id_captures: &ID_CAPTURES,
    problem,
};

/// The document describing `operations`.
pub(crate) fn document(operations: &[Operation<Requirement>]) -> Result<Value, serde_json::Error> {
    kc_openapi::document(&SPEC, operations)
}
