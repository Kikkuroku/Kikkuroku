use kc_model::ProviderClientAuthentication;
use kc_model::realm::SignatureAlgorithm;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::config::ProviderConfigRepresentation;
use super::oauth2::OAuth2ProviderRepresentation;
use super::oidc::OidcProviderRepresentation;

/// How the realm authenticates to the provider's token endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProviderAuthenticationRepresentation {
    ClientSecretBasic {
        /// Write-only; a provider keeping a secret method keeps its secret without one.
        #[serde(default, skip_serializing)]
        secret: Option<String>,
    },
    ClientSecretPost {
        /// Write-only; a provider keeping a secret method keeps its secret without one.
        #[serde(default, skip_serializing)]
        secret: Option<String>,
    },
    /// A client assertion signed with the realm's active key for `algorithm`.
    PrivateKeyJwt { algorithm: SignatureAlgorithm },
    /// A client secret the realm signs (ES256) with a key the provider issued, as Sign in with
    /// Apple wants it.
    #[serde(rename_all = "camelCase")]
    SignedClientSecret {
        /// Who issues the secret, e.g. the Apple team id.
        issuer: String,
        /// The id of the key the provider issued.
        key_id: String,
        /// Write-only: the key as a PKCS #8 PEM; a provider keeping this method keeps its key
        /// without one.
        #[serde(default, skip_serializing)]
        private_key: Option<String>,
    },
}

impl From<&ProviderClientAuthentication> for ProviderAuthenticationRepresentation {
    fn from(authentication: &ProviderClientAuthentication) -> Self {
        match authentication {
            ProviderClientAuthentication::ClientSecretBasic { .. } => {
                Self::ClientSecretBasic { secret: None }
            }
            ProviderClientAuthentication::ClientSecretPost { .. } => {
                Self::ClientSecretPost { secret: None }
            }
            ProviderClientAuthentication::PrivateKeyJwt { algorithm } => Self::PrivateKeyJwt {
                algorithm: *algorithm,
            },
            ProviderClientAuthentication::SignedClientSecret { issuer, key_id, .. } => {
                Self::SignedClientSecret {
                    issuer: issuer.clone(),
                    key_id: key_id.clone(),
                    private_key: None,
                }
            }
        }
    }
}

impl<A> ProviderConfigRepresentation<A> {
    /// The configuration with its client authentication replaced through `authentication`.
    pub fn map_authentication<B>(
        self,
        authentication: impl FnOnce(A) -> B,
    ) -> ProviderConfigRepresentation<B> {
        match self {
            Self::Oidc(oidc) => {
                let OidcProviderRepresentation {
                    issuer,
                    endpoints,
                    client_id,
                    client_authentication,
                    scopes,
                    pkce,
                    userinfo,
                    clock_skew_seconds,
                    logout,
                    response_mode,
                    prompt,
                    token_parameters,
                    assertion_grants,
                } = *oidc;
                ProviderConfigRepresentation::Oidc(Box::new(OidcProviderRepresentation {
                    issuer,
                    endpoints,
                    client_id,
                    client_authentication: authentication(client_authentication),
                    scopes,
                    pkce,
                    userinfo,
                    clock_skew_seconds,
                    logout,
                    response_mode,
                    prompt,
                    token_parameters,
                    assertion_grants,
                }))
            }
            Self::OAuth2(oauth2) => {
                let OAuth2ProviderRepresentation {
                    endpoints,
                    client_id,
                    client_authentication,
                    scopes,
                    pkce,
                    claims,
                    prompt,
                    token_parameters,
                } = *oauth2;
                ProviderConfigRepresentation::OAuth2(Box::new(OAuth2ProviderRepresentation {
                    endpoints,
                    client_id,
                    client_authentication: authentication(client_authentication),
                    scopes,
                    pkce,
                    claims,
                    prompt,
                    token_parameters,
                }))
            }
            Self::Preset {
                preset,
                client_id,
                client_authentication,
                parameters,
            } => ProviderConfigRepresentation::Preset {
                preset,
                client_id,
                client_authentication: authentication(client_authentication),
                parameters,
            },
            Self::Saml(saml) => ProviderConfigRepresentation::Saml(saml),
            Self::Custom { provider, config } => {
                ProviderConfigRepresentation::Custom { provider, config }
            }
        }
    }
}
