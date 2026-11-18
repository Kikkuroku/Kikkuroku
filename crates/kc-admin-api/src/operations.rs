//! The API's own operations, by method and path, with what each requires: what permission
//! checks evaluate without running them.

use std::collections::BTreeMap;

use crate::api::Requirement;
use crate::request::Addressing;
use crate::vocabulary::separator;

/// The operations addressing one realm or one of its organizations.
#[derive(Debug, Clone, Default)]
pub(crate) struct Operations(BTreeMap<String, Requirement>);

impl Operations {
    pub(crate) fn of(operations: &[kc_openapi::Operation<Requirement>]) -> Self {
        Self(
            operations
                .iter()
                .filter(|operation| {
                    matches!(
                        operation.requirement.addressing,
                        Addressing::Realm | Addressing::Organization
                    )
                })
                .map(|operation| {
                    let path = kc_openapi::document_path(&operation.path);
                    (
                        name(operation.method.as_str(), &path),
                        operation.requirement,
                    )
                })
                .collect(),
        )
    }

    /// The requirement of the operation `operation` names, as `PUT /admin/v1/realms/{realm}/users/{user}`.
    pub(crate) fn get(&self, operation: &str) -> Option<Requirement> {
        let (method, path) = operation.trim().split_once(separator::OPERATION)?;
        self.0
            .get(&name(&method.to_ascii_uppercase(), path.trim()))
            .copied()
    }
}

fn name(method: &str, path: &str) -> String {
    [method, separator::OPERATION, path].concat()
}
