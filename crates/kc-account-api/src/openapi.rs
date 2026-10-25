//! The account API's OpenAPI 3.1 document, assembled from the operations its routes are
//! registered with.

use kc_openapi::{Operation, Spec};
use schemars::{Schema, SchemaGenerator};
use serde_json::{Map, Value};

use crate::error::Problem;
use crate::role::AccountRole;
use crate::state::AccountState;
use crate::vocabulary::openapi;

/// Account routes and their operations.
pub(crate) type Api = kc_openapi::Api<AccountState, Requirement>;

/// What an operation requires of its caller: one of the `account` roles.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Requirement {
    pub(crate) roles: &'static [AccountRole],
}

impl kc_openapi::Requirement for Requirement {
    fn extensions(&self) -> Map<String, Value> {
        let roles = self
            .roles
            .iter()
            .map(|role| Value::from(role.name()))
            .collect();
        Map::from_iter([(openapi::REQUIRED_ROLES.to_owned(), Value::Array(roles))])
    }
}

fn problem(generator: &mut SchemaGenerator) -> Schema {
    generator.subschema_for::<Problem<'static>>()
}

const SPEC: Spec = Spec {
    title: openapi::TITLE,
    version: openapi::API_VERSION,
    id_captures: &[],
    problem,
};

/// The document describing `operations`.
pub(crate) fn document(operations: &[Operation<Requirement>]) -> Value {
    kc_openapi::document(&SPEC, operations)
}
