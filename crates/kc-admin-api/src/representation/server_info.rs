use kc_authn::Registry;
use kc_model::{GrantType, KeyAlgorithm};
use schemars::JsonSchema;
use serde::Serialize;

use super::ProviderRepresentation;

/// What the installation runs and supports. Read-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ServerInfoRepresentation {
    pub version: &'static str,
    /// Algorithms of realm keys.
    pub key_algorithms: Vec<KeyAlgorithm>,
    /// Grants clients may be allowed.
    pub grant_types: Vec<&'static str>,
    /// Steps of authentication flows, by id.
    pub authenticators: Vec<ProviderRepresentation>,
}

impl ServerInfoRepresentation {
    pub fn of(authenticators: &Registry) -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION"),
            key_algorithms: KeyAlgorithm::ALL.to_vec(),
            grant_types: GrantType::ALL.into_iter().map(GrantType::as_str).collect(),
            authenticators: ProviderRepresentation::all(authenticators),
        }
    }
}
