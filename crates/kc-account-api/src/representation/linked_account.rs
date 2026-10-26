use kc_model::{Alias, FederatedIdentity, IdentityProvider, RequestedAction};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// An identity provider the user's account is linked to, or may be linked to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct LinkedAccountRepresentation {
    /// The identity provider's alias.
    pub provider: Alias,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub linked: bool,
    /// The user's name at the provider, when linked and the provider named it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Links the account once the user signed in at the provider (`kc_action`); absent when
    /// linked, or when the realm does not let applications ask for linking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_action: Option<String>,
}

impl LinkedAccountRepresentation {
    /// `provider`, with the user's `identity` at it when linked; `link` is the alias of the
    /// realm's linking action.
    pub(crate) fn of(
        provider: &IdentityProvider,
        identity: Option<&FederatedIdentity>,
        link: Option<&Alias>,
    ) -> Self {
        Self {
            provider: provider.alias.clone(),
            display_name: provider.display_name.clone(),
            linked: identity.is_some(),
            username: identity.and_then(|identity| identity.username.clone()),
            link_action: link.filter(|_| identity.is_none()).map(|alias| {
                RequestedAction::new(alias.clone())
                    .with_parameter(provider.alias.as_str())
                    .to_string()
            }),
        }
    }
}
