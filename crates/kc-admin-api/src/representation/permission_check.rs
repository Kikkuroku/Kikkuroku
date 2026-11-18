use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::AdminError;

/// May the caller perform an operation of this API on a target, without performing it?
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PermissionCheck {
    /// An operation of this API as its OpenAPI document names it, the method and the path:
    /// `PUT /admin/v1/realms/{realm}/users/{user}`. Only operations addressing a realm or an
    /// organization of it.
    pub operation: String,
    /// The ids the path's captures name, by capture: `{"user": "…"}`; the realm is the
    /// addressed one.
    #[serde(default)]
    pub target: BTreeMap<String, String>,
}

/// What the operation would answer before running: allowed, or the refusal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PermissionCheckResult {
    pub allowed: bool,
    /// The refusal's status: 401 for a step-up the session lacks, 403, or 404 for a target the
    /// check does not name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// The refusal's `kind`, as in problem details.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<&'static str>,
    /// The refusal's message key, e.g. `error-superior`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

impl PermissionCheckResult {
    pub(crate) const ALLOWED: Self = Self {
        allowed: true,
        status: None,
        kind: None,
        code: None,
    };

    pub(crate) fn of(checked: Result<(), AdminError>) -> Self {
        match checked {
            Ok(()) => Self::ALLOWED,
            Err(refusal) => Self {
                allowed: false,
                status: Some(refusal.kind().status().as_u16()),
                kind: Some(refusal.kind().code()),
                code: refusal.code().map(str::to_owned),
            },
        }
    }
}
