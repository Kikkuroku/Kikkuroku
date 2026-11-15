use kc_authn::{Provider, Registry};
use kc_model::ProviderId;
use schemars::JsonSchema;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKindRepresentation {
    Authenticator,
    Condition,
    /// Renders a sub-flow (its `form`).
    Form,
    /// A step of a sub-flow rendered by a form.
    FormAction,
}

/// A flow step provider the server offers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProviderRepresentation {
    pub id: ProviderId,
    pub kind: ProviderKindRepresentation,
}

impl ProviderRepresentation {
    /// Every provider of `registry`, by id.
    #[must_use]
    pub fn all(registry: &Registry) -> Vec<Self> {
        registry
            .providers()
            .map(|(id, provider)| Self {
                id: id.clone(),
                kind: match provider {
                    Provider::Authenticator(_) => ProviderKindRepresentation::Authenticator,
                    Provider::Condition(_) => ProviderKindRepresentation::Condition,
                    Provider::Form(_) => ProviderKindRepresentation::Form,
                    Provider::FormAction(_) => ProviderKindRepresentation::FormAction,
                },
            })
            .collect()
    }
}
