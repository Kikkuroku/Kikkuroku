use std::collections::BTreeSet;
use std::time::Duration;

use kc_broker::{PresetClient, PresetError, Presets};
use kc_crypto::{SigningKey, pkcs8_from_pem};
use kc_model::realm::SignatureAlgorithm;
use kc_model::validation::{FieldPath, Refused, Rule, Validated, validated};
use kc_model::{
    AdminRoleMapping, Alias, AuthenticationFlowId, ClaimPath, ClientIdentifier, CustomProvider,
    IdentityProvider, IdentityProviderConfig, IdentityProviderId, Invalid, KeyAlgorithm,
    LoginVisibility, OAuth2Endpoints, OAuth2ProviderConfig, OidcEndpoints, OidcProviderConfig,
    ProviderClientAuthentication, ProviderEndpoints, ProviderId, ProviderLogout, ProviderPrompt,
    ProviderResponseMode, RealmContext, ScopeName, Secret, StringMap, SyncMode, TokenParameters,
    UserClaims,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::saml_provider::SamlProviderRepresentation;
use super::{AssertionGrantsRepresentation, yes};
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
    /// Whether the provider's mappers may grant the realm's admin roles.
    #[serde(default)]
    pub admin_roles: AdminRoleMapping,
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

/// A provider speaking OAuth 2.0 without OpenID Connect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    rename_all = "camelCase",
    deny_unknown_fields,
    bound(deserialize = "A: Deserialize<'de>")
)]
#[schemars(rename = "OAuth2Provider{A}")]
pub struct OAuth2ProviderRepresentation<A = ProviderAuthenticationRepresentation> {
    pub endpoints: OAuth2EndpointsRepresentation,
    /// The realm's client id at the provider.
    pub client_id: ClientIdentifier,
    pub client_authentication: A,
    #[serde(default)]
    pub scopes: BTreeSet<ScopeName>,
    /// Sends a PKCE `S256` challenge.
    #[serde(default = "yes")]
    pub pkce: bool,
    /// Where the user endpoint's answer names who signed in.
    pub claims: UserClaimsRepresentation,
    /// What logins ask the provider for in `prompt`.
    #[serde(default)]
    pub prompt: ProviderPrompt,
    /// Added to the token requests; the token request's own parameters are reserved.
    #[serde(default)]
    pub token_parameters: TokenParameters,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OAuth2EndpointsRepresentation {
    pub authorization: Url,
    pub token: Url,
    /// Answers JSON about the user the access token belongs to.
    pub user: Url,
}

/// Paths into the user endpoint's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserClaimsRepresentation {
    /// The identity's stable key; a number is taken as its decimal text.
    pub subject: ClaimPath,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<ClaimPath>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<ClaimPath>,
    /// Without one, the provider's e-mail addresses count as unverified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<ClaimPath>,
    /// Split at its first space without `givenName` and `familyName`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<ClaimPath>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub given_name: Option<ClaimPath>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family_name: Option<ClaimPath>,
}

impl From<&UserClaims> for UserClaimsRepresentation {
    fn from(claims: &UserClaims) -> Self {
        Self {
            subject: claims.subject.clone(),
            username: claims.username.clone(),
            email: claims.email.clone(),
            email_verified: claims.email_verified.clone(),
            name: claims.name.clone(),
            given_name: claims.given_name.clone(),
            family_name: claims.family_name.clone(),
        }
    }
}

impl From<UserClaimsRepresentation> for UserClaims {
    fn from(claims: UserClaimsRepresentation) -> Self {
        Self {
            subject: claims.subject,
            username: claims.username,
            email: claims.email,
            email_verified: claims.email_verified,
            name: claims.name,
            given_name: claims.given_name,
            family_name: claims.family_name,
        }
    }
}

/// An OpenID Provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    rename_all = "camelCase",
    deny_unknown_fields,
    bound(deserialize = "A: Deserialize<'de>")
)]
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
    /// Whether logging out of the realm also logs the browser out at the provider; upstream
    /// back-channel logouts are accepted either way.
    #[serde(default)]
    pub logout: ProviderLogout,
    /// How the provider answers logins: `query`, or `form_post` (needed by Apple for names
    /// and e-mail addresses).
    #[serde(default)]
    pub response_mode: ProviderResponseMode,
    /// What logins ask the provider for in `prompt`.
    #[serde(default)]
    pub prompt: ProviderPrompt,
    /// Added to the token requests; the token request's own parameters are reserved.
    #[serde(default)]
    pub token_parameters: TokenParameters,
    /// Whether clients may exchange the provider's assertions for tokens (JWT bearer grant).
    #[serde(default)]
    pub assertion_grants: AssertionGrantsRepresentation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EndpointsRepresentation {
    pub authorization: Url,
    pub token: Url,
    pub jwks: Url,
    #[serde(default)]
    pub userinfo: Option<Url>,
    /// Where browsers log out at the provider.
    #[serde(default)]
    pub end_session: Option<Url>,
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
            admin_roles: provider.admin_roles,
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

impl OAuth2ProviderRepresentation {
    fn settings(
        self,
        current: Option<&ProviderClientAuthentication>,
        at: &FieldPath,
    ) -> Validated<OAuth2ProviderConfig> {
        let client_authentication = client_authentication(self.client_authentication, current, at)
            .map_err(|refused| vec![refused])?;
        Ok(OAuth2ProviderConfig {
            endpoints: OAuth2Endpoints {
                authorization: self.endpoints.authorization,
                token: self.endpoints.token,
                user: self.endpoints.user,
            },
            client_id: self.client_id,
            client_authentication,
            scopes: self.scopes,
            pkce: self.pkce,
            claims: self.claims.into(),
            prompt: self.prompt,
            token_parameters: self.token_parameters,
        })
    }
}

/// Where a provider's secret or key goes: the issuer and endpoints of an OpenID provider, the
/// token endpoint of an OAuth 2.0 one.
fn destination(config: &IdentityProviderConfig) -> Option<String> {
    match config {
        IdentityProviderConfig::Oidc(oidc) => {
            serde_json::to_string(&(&oidc.issuer, &oidc.endpoints)).ok()
        }
        IdentityProviderConfig::OAuth2(oauth2) => Some(oauth2.endpoints.token.to_string()),
        IdentityProviderConfig::Saml(_) | IdentityProviderConfig::Custom(_) => None,
    }
}

/// How the realm authenticates to its provider as `given` says, at `at`; a method without its
/// secret or key keeps the one of the `current` method of its kind.
fn client_authentication(
    given: ProviderAuthenticationRepresentation,
    current: Option<&ProviderClientAuthentication>,
    at: &FieldPath,
) -> Result<ProviderClientAuthentication, Refused> {
    let at = at.at(field::CLIENT_AUTHENTICATION);
    let kept = |given: Option<String>, current: Option<&Secret>, member: &str| {
        given
            .filter(|secret| !secret.is_empty())
            .map(Secret::new)
            .or_else(|| current.cloned())
            .ok_or_else(|| Refused::new(at.at(member), Invalid::Required))
    };
    let current_secret = current.and_then(|current| match current {
        ProviderClientAuthentication::ClientSecretBasic { secret }
        | ProviderClientAuthentication::ClientSecretPost { secret } => Some(secret),
        _ => None,
    });
    let current_key = current.and_then(|current| match current {
        ProviderClientAuthentication::SignedClientSecret { private_key, .. } => Some(private_key),
        _ => None,
    });
    let secret = |given| kept(given, current_secret, field::PROVIDER_SECRET);
    match given {
        ProviderAuthenticationRepresentation::ClientSecretBasic { secret: given } => {
            secret(given).map(|secret| ProviderClientAuthentication::ClientSecretBasic { secret })
        }
        ProviderAuthenticationRepresentation::ClientSecretPost { secret: given } => {
            secret(given).map(|secret| ProviderClientAuthentication::ClientSecretPost { secret })
        }
        ProviderAuthenticationRepresentation::PrivateKeyJwt { algorithm } => {
            Ok(ProviderClientAuthentication::PrivateKeyJwt { algorithm })
        }
        ProviderAuthenticationRepresentation::SignedClientSecret {
            issuer,
            key_id,
            private_key,
        } => {
            let private_key = kept(private_key, current_key, field::PRIVATE_KEY)?;
            pkcs8_from_pem(private_key.expose())
                .and_then(|der| SigningKey::imported(key_id.as_str(), KeyAlgorithm::Es256, &der))
                .map_err(|err| {
                    Refused::new(
                        at.at(field::PRIVATE_KEY),
                        Invalid::Malformed {
                            reason: err.to_string(),
                        },
                    )
                })?;
            Ok(ProviderClientAuthentication::SignedClientSecret {
                issuer,
                key_id,
                private_key,
            })
        }
    }
}

impl IdentityProviderRepresentation {
    /// A new provider `id` of `realm`; a preset configuration is made by `presets`.
    pub fn create(
        self,
        id: IdentityProviderId,
        realm: RealmContext,
        presets: &Presets,
    ) -> Validated<IdentityProvider> {
        let alias = self.alias.clone();
        self.built(None, presets, |config| {
            IdentityProvider::new(id, realm, alias, config)
        })
    }

    /// `base` with this representation applied; a secret method without a secret keeps the
    /// secret `base` holds while the provider stays where it was (its issuer and endpoints), so
    /// a kept secret goes nowhere else. Whether the flows exist is left to the caller.
    pub fn apply(self, base: IdentityProvider, presets: &Presets) -> Validated<IdentityProvider> {
        let current = base.config.client_authentication().cloned();
        let before = destination(&base.config);
        let kept = self
            .clone()
            .built(current.as_ref(), presets, |_| base.clone())?;
        if destination(&kept.config) == before {
            Ok(kept)
        } else {
            self.built(None, presets, |_| base)
        }
    }

    fn built(
        self,
        current: Option<&ProviderClientAuthentication>,
        presets: &Presets,
        base: impl FnOnce(IdentityProviderConfig) -> IdentityProvider,
    ) -> Validated<IdentityProvider> {
        let at = FieldPath::member(field::CONFIG);
        let config = match self.config {
            ProviderConfigRepresentation::Oidc(oidc) => oidc
                .settings(current, &at)
                .map(IdentityProviderConfig::from)?,
            ProviderConfigRepresentation::OAuth2(oauth2) => oauth2
                .settings(current, &at)
                .map(IdentityProviderConfig::from)?,
            ProviderConfigRepresentation::Preset {
                preset,
                client_id,
                client_authentication: given,
                parameters,
            } => {
                let authentication =
                    client_authentication(given, current, &at).map_err(|refused| vec![refused])?;
                let client = PresetClient {
                    client_id,
                    authentication,
                };
                presets
                    .configure(&preset, client, &parameters)
                    .map_err(|error| vec![preset_refusal(&at, error)])?
            }
            ProviderConfigRepresentation::Saml(saml) => saml
                .settings(&at)
                .map(|config| IdentityProviderConfig::Saml(Box::new(config)))?,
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
            admin_roles: self.admin_roles,
            first_broker_login_flow: self.first_broker_login_flow,
            post_broker_login_flow: self.post_broker_login_flow,
            config: config.clone(),
            ..base(config)
        })
    }
}

/// Where and why a preset refused to configure the provider at `at`.
fn preset_refusal(at: &FieldPath, error: PresetError) -> Refused {
    let parameter = |name: &str| at.at(field::PARAMETERS).at(name);
    match error {
        PresetError::UnknownParameter(name) => Refused::new(parameter(&name), Invalid::Unsupported),
        PresetError::MissingParameter(name) => Refused::new(parameter(name), Invalid::Required),
        PresetError::InvalidParameter { name, allowed } => {
            Refused::new(parameter(name), Invalid::Characters { allowed })
        }
        _ => Refused::new(at.at(field::PRESET), Invalid::Unsupported),
    }
}

impl OidcProviderRepresentation {
    fn settings(
        self,
        current: Option<&ProviderClientAuthentication>,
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
        let authentication = client_authentication(self.client_authentication, current, at);
        let assertion_grants = self.assertion_grants.settings(at);
        let refusals = issuer
            .into_iter()
            .chain(skew)
            .chain(authentication.as_ref().err().cloned())
            .chain(assertion_grants.as_ref().err().cloned());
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
                        end_session: endpoints.end_session,
                    }))
                }),
            client_id: self.client_id,
            client_authentication,
            scopes: self.scopes,
            pkce: self.pkce,
            userinfo: self.userinfo,
            clock_skew: Duration::from_secs(self.clock_skew_seconds),
            logout: self.logout,
            response_mode: self.response_mode,
            prompt: self.prompt,
            token_parameters: self.token_parameters,
            assertion_grants: assertion_grants.unwrap_or_default(),
        });
        match config {
            Ok(config) => validated(config, refusals),
            Err(_) => Err(refusals),
        }
    }
}
