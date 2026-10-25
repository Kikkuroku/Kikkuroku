use kc_model::{Alias, ClientIdentifier, Email};
use schemars::JsonSchema;
use serde::Deserialize;
use url::Url;

/// An e-mail asking a user to complete required actions.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExecuteActionsEmail {
    /// Enabled required actions of the realm, in the order the user goes through them.
    pub actions: Vec<Alias>,
    /// The OAuth `client_id` the link is issued to.
    pub client_id: ClientIdentifier,
    /// Where the user goes once done; one of the client's redirect URIs.
    pub redirect_uri: Url,
}

/// An e-mail asking a user to verify their address.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerificationEmail {
    /// The OAuth `client_id` the link is issued to.
    pub client_id: ClientIdentifier,
}

/// A test e-mail through the realm's mail settings.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EmailTest {
    pub to: Email,
}
