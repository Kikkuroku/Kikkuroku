use kc_model::{
    ClientIdentifier, IdentityProviderConfig, ProviderClientAuthentication, ProviderEndpoints,
    ProviderId, StringMap,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::representation::AssertionGrantsRepresentation;
use crate::representation::saml_provider::SamlProviderRepresentation;

use super::authentication::ProviderAuthenticationRepresentation;
use super::oauth2::{
    OAuth2EndpointsRepresentation, OAuth2ProviderRepresentation, UserClaimsRepresentation,
};
use super::oidc::{EndpointsRepresentation, OidcProviderRepresentation};

/// How the realm talks to the provider; it authenticates to the provider as `A` says: without
/// the secret in the admin API, with it in documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "snake_case",
    deny_unknown_fields,
    bound(deserialize = "A: Deserialize<'de>")
)]
#[schemars(rename = "ProviderConfig{A}")]
pub enum ProviderConfigRepresentation<A = ProviderAuthenticationRepresentation> {
    Oidc(Box<OidcProviderRepresentation<A>>),
    /// A provider speaking OAuth 2.0 alone; who signed in comes from its user endpoint.
    #[serde(rename = "oauth2")]
    OAuth2(Box<OAuth2ProviderRepresentation<A>>),
    /// A SAML 2.0 identity provider.
    Saml(Box<SamlProviderRepresentation>),
    /// A well-known provider, configured from the preset of that name: written only, read
    /// back as the OpenID Connect or OAuth 2.0 configuration it stands for.
    #[serde(rename_all = "camelCase")]
    Preset {
        /// `github`, `gitlab`, `google`, `linkedin`, `microsoft`, `facebook`, `apple`, or a
        /// preset the server's extensions add.
        preset: ProviderId,
        /// The realm's client id at the provider.
        client_id: ClientIdentifier,
        client_authentication: A,
        /// What the preset reads besides the client: `tenant` for `microsoft` (the directory,
        /// `common` by default), `version` for `facebook` (the Graph API version).
        #[serde(default, skip_serializing_if = "StringMap::is_empty")]
        parameters: StringMap,
    },
    /// Handled by the connector registered as `provider`.
    Custom {
        provider: ProviderId,
        #[serde(default)]
        config: StringMap,
    },
}

impl From<&IdentityProviderConfig> for ProviderConfigRepresentation {
    fn from(config: &IdentityProviderConfig) -> Self {
        Self::of(config, |authentication| authentication.into())
    }
}

impl<A> ProviderConfigRepresentation<A> {
    /// `config`, showing how the realm authenticates to the provider through `authentication`.
    pub fn of(
        config: &IdentityProviderConfig,
        authentication: impl FnOnce(&ProviderClientAuthentication) -> A,
    ) -> Self {
        match config {
            IdentityProviderConfig::Oidc(oidc) => {
                Self::Oidc(Box::new(OidcProviderRepresentation {
                    issuer: oidc.issuer.clone(),
                    endpoints: match &oidc.endpoints {
                        ProviderEndpoints::Discovered => None,
                        ProviderEndpoints::Configured(endpoints) => Some(EndpointsRepresentation {
                            authorization: endpoints.authorization.clone(),
                            token: endpoints.token.clone(),
                            jwks: endpoints.jwks.clone(),
                            userinfo: endpoints.userinfo.clone(),
                            end_session: endpoints.end_session.clone(),
                        }),
                    },
                    client_id: oidc.client_id.clone(),
                    client_authentication: authentication(&oidc.client_authentication),
                    scopes: oidc.scopes.clone(),
                    pkce: oidc.pkce,
                    userinfo: oidc.userinfo,
                    clock_skew_seconds: oidc.clock_skew.as_secs(),
                    logout: oidc.logout,
                    response_mode: oidc.response_mode,
                    prompt: oidc.prompt.clone(),
                    token_parameters: oidc.token_parameters.clone(),
                    assertion_grants: AssertionGrantsRepresentation::from(&oidc.assertion_grants),
                }))
            }
            IdentityProviderConfig::OAuth2(oauth2) => {
                Self::OAuth2(Box::new(OAuth2ProviderRepresentation {
                    endpoints: OAuth2EndpointsRepresentation {
                        authorization: oauth2.endpoints.authorization.clone(),
                        token: oauth2.endpoints.token.clone(),
                        user: oauth2.endpoints.user.clone(),
                    },
                    client_id: oauth2.client_id.clone(),
                    client_authentication: authentication(&oauth2.client_authentication),
                    scopes: oauth2.scopes.clone(),
                    pkce: oauth2.pkce,
                    claims: UserClaimsRepresentation::from(&oauth2.claims),
                    prompt: oauth2.prompt.clone(),
                    token_parameters: oauth2.token_parameters.clone(),
                }))
            }
            IdentityProviderConfig::Saml(saml) => {
                Self::Saml(Box::new(SamlProviderRepresentation::from(saml.as_ref())))
            }
            IdentityProviderConfig::Custom(custom) => Self::Custom {
                provider: custom.provider.clone(),
                config: custom.config.clone(),
            },
        }
    }
}
