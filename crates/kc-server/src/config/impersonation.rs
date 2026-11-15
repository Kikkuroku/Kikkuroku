use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Impersonation beside the token exchange's `requested_subject`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ImpersonationConfig {
    /// Serve `POST /realms/{realm}/protocol/openid-connect/impersonate`: a token exchange that
    /// impersonates the user `target` names.
    pub endpoint: bool,
}
