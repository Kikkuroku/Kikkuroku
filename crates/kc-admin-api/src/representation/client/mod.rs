mod authentication;
mod encryption;
mod oidc;
mod options;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use kc_model::resource_server::ResourceServer;
use kc_model::validation::{Refused, Validated};
use kc_model::{
    AuthenticationFlowId, Client, ClientId, ClientIdentifier, ClientScopeId, Secret, SecretHash,
    Timestamp,
};
use kc_model::{ClientProtocol, Invalid, OidcSettings};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::{SamlRepresentation, yes};
use crate::vocabulary::field;

pub use self::authentication::*;
pub use self::encryption::*;
pub use self::oidc::*;
pub use self::options::*;

/// A client. `authentication` never contains secrets: a secret is generated when a client
/// starts using secret authentication and returned once, next to the representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClientRepresentation {
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<ClientId>,
    pub client_id: ClientIdentifier,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub authentication: ClientAuthenticationRepresentation,
    /// OpenID Connect settings; unset for a SAML client, defaults for a new OpenID Connect one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<OidcRepresentation>,
    /// Makes the client a SAML 2.0 service provider; it then has no `oidc` settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saml: Option<SamlRepresentation>,
    #[serde(default)]
    pub root_url: Option<Url>,
    #[serde(default)]
    pub home_url: Option<Url>,
    #[serde(default)]
    pub consent_required: bool,
    /// `false` (the default): only roles in the scope mappings reach tokens.
    #[serde(default)]
    pub full_scope_allowed: bool,
    /// Client scopes by id. Unset: the realm's default scopes for a new client, unchanged for an
    /// existing one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_scopes: Option<BTreeMap<ClientScopeId, ScopeBindingRepresentation>>,
    /// Overrides the realm's browser flow.
    #[serde(default)]
    pub browser_flow: Option<AuthenticationFlowId>,
    /// Tokens issued to the client before this instant are rejected.
    #[serde(default)]
    pub revoked_before: Option<Timestamp>,
}

/// A client's newly generated secret, shown once.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ClientSecretResponse {
    pub secret: Secret,
    /// When the secret stops being accepted; `None`: it does not expire.
    pub secret_expires_at: Option<Timestamp>,
    /// When the replaced secret stops being accepted; `None`: it is no longer accepted.
    pub previous_secret_expires_at: Option<Timestamp>,
}

/// A created or updated client, with its secret when one was generated.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ClientResponse {
    #[serde(flatten)]
    pub client: ClientRepresentation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<Secret>,
}

impl From<&Client> for ClientRepresentation {
    fn from(client: &Client) -> Self {
        Self {
            id: Some(client.id),
            client_id: client.client_id.clone(),
            name: client.name.clone(),
            description: client.description.clone(),
            enabled: client.enabled,
            authentication: (&client.authentication).into(),
            oidc: client.oidc().map(OidcRepresentation::from),
            saml: client.saml().map(SamlRepresentation::from),
            root_url: client.root_url.clone(),
            home_url: client.home_url.clone(),
            consent_required: client.consent_required,
            full_scope_allowed: client.full_scope_allowed,
            client_scopes: Some(
                client
                    .client_scopes
                    .iter()
                    .map(|(id, binding)| (*id, (*binding).into()))
                    .collect(),
            ),
            browser_flow: client.browser_flow,
            revoked_before: client.revoked_before,
        }
    }
}

/// The settings of `client` as resource server, if it acts as one.
fn resource_server(client: &Client) -> Option<ResourceServer> {
    match &client.protocol {
        ClientProtocol::OpenIdConnect(oidc) => oidc.authorization,
        ClientProtocol::Saml(_) => None,
    }
}

impl ClientRepresentation {
    /// `base` with this representation applied. Client scopes are kept when unset; protocol
    /// mappers, scope mappings and the settings as resource server are not part of the
    /// representation and stay unchanged.
    /// Without `fresh_secret`, a client switching to secret authentication must be given one.
    pub fn apply(self, base: Client, fresh_secret: Option<&SecretHash>) -> Validated<Client> {
        let authentication = self
            .authentication
            .authentication(base.authentication.clone(), fresh_secret);
        let protocol = match (self.saml, self.oidc) {
            (Some(_), Some(_)) => Err(vec![Refused::new(
                field::SAML,
                Invalid::Malformed {
                    reason: field::ONE_PROTOCOL.to_owned(),
                },
            )]),
            (Some(saml), None) => saml
                .settings()
                .map(|saml| ClientProtocol::Saml(Box::new(saml))),
            (None, oidc) => oidc.unwrap_or_default().settings().map(|oidc| {
                ClientProtocol::OpenIdConnect(Box::new(OidcSettings {
                    authorization: resource_server(&base),
                    ..oidc
                }))
            }),
        };
        let (authentication, protocol) = match (authentication, protocol) {
            (Ok(authentication), Ok(protocol)) => (authentication, protocol),
            (authentication, protocol) => {
                return Err(authentication
                    .err()
                    .into_iter()
                    .chain(protocol.err().into_iter().flatten())
                    .collect());
            }
        };
        let protocol_field = match protocol {
            ClientProtocol::OpenIdConnect(_) => field::OIDC,
            ClientProtocol::Saml(_) => field::SAML,
        };
        let client = Client {
            client_id: self.client_id,
            name: self.name,
            description: self.description,
            enabled: self.enabled,
            root_url: self.root_url,
            home_url: self.home_url,
            consent_required: self.consent_required,
            full_scope_allowed: self.full_scope_allowed,
            client_scopes: self.client_scopes.map_or(base.client_scopes, |scopes| {
                scopes
                    .into_iter()
                    .map(|(id, binding)| (id, binding.into()))
                    .collect()
            }),
            browser_flow: self.browser_flow,
            revoked_before: self.revoked_before,
            authentication,
            protocol,
            ..base
        };
        client
            .validate()
            .map_err(|err| vec![Refused::new(protocol_field, err)])
            .map(|()| client)
    }
}
