use std::collections::BTreeSet;
use std::time::Duration;

use kc_model::realm::SignatureAlgorithm;
use kc_model::validation::{FieldPath, Refused, Rule, Validated, validated};
use kc_model::{
    Alias, AuthenticationFlowId, ClientIdentifier, CustomProvider, IdentityProvider,
    IdentityProviderConfig, IdentityProviderId, Invalid, LoginVisibility, OidcEndpoints,
    OidcProviderConfig, ProviderClientAuthentication, ProviderEndpoints, ProviderId, RealmContext,
    ScopeName, Secret, StringMap, SyncMode,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::yes;
use crate::vocabulary::field;
use crate::vocabulary::limit::CLOCK_SKEW_SECONDS;

/// An external identity provider users sign in with or link their accounts to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IdentityProviderRepresentation {
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<IdentityProviderId>,
    /// Part of the broker URLs; cannot change while mappers or linked accounts refer to it.
    pub alias: Alias,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// E-mail addresses the provider marks as verified are taken as verified.
    #[serde(default)]
    pub trust_email: bool,
    #[serde(default)]
    pub store_token: bool,
    #[serde(default)]
    pub visibility: LoginVisibility,
    #[serde(default)]
    pub sync_mode: SyncMode,
    #[serde(default)]
    pub first_broker_login_flow: Option<AuthenticationFlowId>,
    #[serde(default)]
    pub post_broker_login_flow: Option<AuthenticationFlowId>,
    pub config: ProviderConfigRepresentation,
}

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
    /// Handled by the connector registered as `provider`.
    Custom {
        provider: ProviderId,
        #[serde(default)]
        config: StringMap,
    },
}

/// An OpenID Provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", bound(deserialize = "A: Deserialize<'de>"))]
#[schemars(rename = "OidcProvider{A}")]
pub struct OidcProviderRepresentation<A = ProviderAuthenticationRepresentation> {
    /// ID tokens must carry it as `iss`, byte for byte.
    pub issuer: String,
    /// The provider's endpoints; read from its discovery document without them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoints: Option<EndpointsRepresentation>,
    /// The realm's client id at the provider.
    pub client_id: ClientIdentifier,
    pub client_authentication: A,
    /// Requested besides `openid`.
    #[serde(default)]
    pub scopes: BTreeSet<ScopeName>,
    /// Sends a PKCE `S256` challenge.
    #[serde(default = "yes")]
    pub pkce: bool,
    /// Reads claims from the userinfo endpoint besides the ID token.
    #[serde(default)]
    pub userinfo: bool,
    #[serde(default)]
    pub clock_skew_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EndpointsRepresentation {
    pub authorization: Url,
    pub token: Url,
    pub jwks: Url,
    #[serde(default)]
    pub userinfo: Option<Url>,
}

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
}

impl From<&IdentityProvider> for IdentityProviderRepresentation {
    fn from(provider: &IdentityProvider) -> Self {
        Self {
            id: Some(provider.id),
            alias: provider.alias.clone(),
            display_name: provider.display_name.clone(),
            enabled: provider.enabled,
            trust_email: provider.trust_email,
            store_token: provider.store_token,
            visibility: provider.visibility,
            sync_mode: provider.sync_mode,
            first_broker_login_flow: provider.first_broker_login_flow,
            post_broker_login_flow: provider.post_broker_login_flow,
            config: ProviderConfigRepresentation::from(&provider.config),
        }
    }
}

impl From<&IdentityProviderConfig> for ProviderConfigRepresentation {
    fn from(config: &IdentityProviderConfig) -> Self {
        Self::of(config, |authentication| authentication.into())
    }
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
        }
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
                        }),
                    },
                    client_id: oidc.client_id.clone(),
                    client_authentication: authentication(&oidc.client_authentication),
                    scopes: oidc.scopes.clone(),
                    pkce: oidc.pkce,
                    userinfo: oidc.userinfo,
                    clock_skew_seconds: oidc.clock_skew.as_secs(),
                }))
            }
            IdentityProviderConfig::Custom(custom) => Self::Custom {
                provider: custom.provider.clone(),
                config: custom.config.clone(),
            },
        }
    }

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
                }))
            }
            Self::Custom { provider, config } => {
                ProviderConfigRepresentation::Custom { provider, config }
            }
        }
    }
}

/// The secret `config` authenticates to its provider with, if any.
fn secret_of(config: &IdentityProviderConfig) -> Option<Secret> {
    match config.oidc()?.client_authentication {
        ProviderClientAuthentication::ClientSecretBasic { ref secret }
        | ProviderClientAuthentication::ClientSecretPost { ref secret } => Some(secret.clone()),
        ProviderClientAuthentication::PrivateKeyJwt { .. } => None,
    }
}

impl IdentityProviderRepresentation {
    /// A new provider `id` of `realm`.
    pub fn create(
        self,
        id: IdentityProviderId,
        realm: RealmContext,
    ) -> Validated<IdentityProvider> {
        let alias = self.alias.clone();
        self.built(None, |config| {
            IdentityProvider::new(id, realm, alias, config)
        })
    }

    /// `base` with this representation applied; a secret method without a secret keeps the
    /// secret `base` holds. Whether the flows exist is left to the caller.
    pub fn apply(self, base: IdentityProvider) -> Validated<IdentityProvider> {
        let secret = secret_of(&base.config);
        self.built(secret.as_ref(), |_| base)
    }

    fn built(
        self,
        current_secret: Option<&Secret>,
        base: impl FnOnce(IdentityProviderConfig) -> IdentityProvider,
    ) -> Validated<IdentityProvider> {
        let at = FieldPath::member(field::CONFIG);
        let config = match self.config {
            ProviderConfigRepresentation::Oidc(oidc) => oidc
                .settings(current_secret, &at)
                .map(IdentityProviderConfig::from)?,
            ProviderConfigRepresentation::Custom { provider, config } => {
                IdentityProviderConfig::Custom(CustomProvider { provider, config })
            }
        };
        Ok(IdentityProvider {
            alias: self.alias,
            display_name: self.display_name,
            enabled: self.enabled,
            trust_email: self.trust_email,
            store_token: self.store_token,
            visibility: self.visibility,
            sync_mode: self.sync_mode,
            first_broker_login_flow: self.first_broker_login_flow,
            post_broker_login_flow: self.post_broker_login_flow,
            config: config.clone(),
            ..base(config)
        })
    }
}

impl OidcProviderRepresentation {
    fn settings(
        self,
        current_secret: Option<&Secret>,
        at: &FieldPath,
    ) -> Validated<OidcProviderConfig> {
        let issuer = Url::parse(&self.issuer).err().map(|_| {
            Refused::new(
                at.at(field::ISSUER),
                Invalid::Malformed {
                    reason: self.issuer.clone(),
                },
            )
        });
        let skew = CLOCK_SKEW_SECONDS.refused(
            &self.clock_skew_seconds,
            at.at(field::CLOCK_SKEW_SECONDS),
            |broken| Invalid::OutOfRange {
                min: 0,
                max: broken.limit(),
            },
        );
        let secret_at = at
            .at(field::CLIENT_AUTHENTICATION)
            .at(field::PROVIDER_SECRET);
        let secret = |given: Option<String>| {
            given
                .filter(|secret| !secret.is_empty())
                .map(Secret::new)
                .or_else(|| current_secret.cloned())
                .ok_or_else(|| Refused::new(secret_at.clone(), Invalid::Required))
        };
        let authentication = match self.client_authentication {
            ProviderAuthenticationRepresentation::ClientSecretBasic { secret: given } => {
                secret(given)
                    .map(|secret| ProviderClientAuthentication::ClientSecretBasic { secret })
            }
            ProviderAuthenticationRepresentation::ClientSecretPost { secret: given } => {
                secret(given)
                    .map(|secret| ProviderClientAuthentication::ClientSecretPost { secret })
            }
            ProviderAuthenticationRepresentation::PrivateKeyJwt { algorithm } => {
                Ok(ProviderClientAuthentication::PrivateKeyJwt { algorithm })
            }
        };
        let refusals = issuer
            .into_iter()
            .chain(skew)
            .chain(authentication.as_ref().err().cloned());
        let refusals: Vec<Refused> = refusals.collect();
        let config = authentication.map(|client_authentication| OidcProviderConfig {
            issuer: self.issuer,
            endpoints: self
                .endpoints
                .map_or(ProviderEndpoints::Discovered, |endpoints| {
                    ProviderEndpoints::Configured(Box::new(OidcEndpoints {
                        authorization: endpoints.authorization,
                        token: endpoints.token,
                        jwks: endpoints.jwks,
                        userinfo: endpoints.userinfo,
                    }))
                }),
            client_id: self.client_id,
            client_authentication,
            scopes: self.scopes,
            pkce: self.pkce,
            userinfo: self.userinfo,
            clock_skew: Duration::from_secs(self.clock_skew_seconds),
        });
        match config {
            Ok(config) => validated(config, refusals),
            Err(_) => Err(refusals),
        }
    }
}
