//! The account API's OpenAPI 3.1 document, assembled from the operations its routes are
//! registered with.

use kc_openapi::{Operation, Spec};
use schemars::{Schema, SchemaGenerator};
use serde_json::{Map, Value};

use crate::error::Problem;
use crate::request::StepUp;
use crate::role::AccountRole;
use crate::state::AccountState;
use crate::vocabulary::{openapi, path};

/// Account routes and their operations.
pub(crate) type Api = kc_openapi::Api<AccountState, Requirement>;

/// What an operation requires of its caller: one of the `account` roles, and a step-up when
/// it is sensitive.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Requirement {
    pub(crate) roles: &'static [AccountRole],
    pub(crate) step_up: StepUp,
}

impl kc_openapi::Requirement for Requirement {
    fn extensions(&self) -> Map<String, Value> {
        let roles = self
            .roles
            .iter()
            .map(|role| Value::from(role.name()))
            .collect();
        let step_up = match self.step_up {
            StepUp::Never => None,
            StepUp::WhenSensitive => Some(Value::from(openapi::STEP_UP_WHEN_SENSITIVE)),
            StepUp::Required => Some(Value::Bool(true)),
        }
        .map(|value| (openapi::STEP_UP.to_owned(), value));
        [(openapi::REQUIRED_ROLES.to_owned(), Value::Array(roles))]
            .into_iter()
            .chain(step_up)
            .collect()
    }
}

fn problem(generator: &mut SchemaGenerator) -> Schema {
    generator.subschema_for::<Problem<'static>>()
}

const SPEC: Spec = Spec {
    title: openapi::TITLE,
    version: openapi::API_VERSION,
    id_captures: &[path::CREDENTIAL, path::SESSION],
    problem,
};

/// The document describing `operations`.
pub(crate) fn document(operations: &[Operation<Requirement>]) -> Result<Value, serde_json::Error> {
    kc_openapi::document(&SPEC, operations)
}
