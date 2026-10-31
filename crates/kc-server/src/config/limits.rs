use kc_model::{Limit, RequestRate};
use serde::{Deserialize, Serialize};

/// What every tenant may use unless its own limits, set through the admin API and applied at
/// once on every instance, say otherwise.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LimitsConfig {
    /// Requests per tenant to its realms (protocol endpoints, logins, the account API) on each
    /// instance; unset: unlimited.
    pub realm_requests: Option<Limit<RequestRate>>,
    /// Requests per tenant to its admin API on each instance; unset: unlimited.
    pub admin_requests: Option<Limit<RequestRate>>,
}
