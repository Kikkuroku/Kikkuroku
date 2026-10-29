use std::collections::{BTreeMap, BTreeSet};

use kc_crypto::x509::DistinguishedName;
use kc_crypto::{JwkSet, hash_secret};
use kc_model::realm::CibaDeliveryMode;
use kc_model::validation::{Refused, Validated, validated};
use kc_model::{
    AccessTokenFormat, AccessTokenProfile, AcrLevels, AcrValue, Alias, AuthenticationFlowId,
    BackchannelLogout, CertificateBinding, CertificateIdentity, Client, ClientAuthentication,
    ClientId, ClientIdentifier, ClientScopeId, ClientSecret, GrantType, HeadlessLogin, JwksSource,
    OidcSettings, PostLogoutRedirects, ProvidedSecret, ResourceIndicator, ScopeBinding, Secret,
    SecretHash, StoredSecret, Timestamp, WebOrigin, WebOrigins,
};
use kc_model::{
    ClientCiba, ClientProtocol, ExchangedRefreshTokens, ImpersonationExchange, Invalid,
    RequestObjectRequirement, RequestObjects,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use super::{SamlRepresentation, SigningAlgorithm, from_seconds, positive, seconds, yes};
use crate::violation::Refusal;
use crate::vocabulary::field;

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
    /// `false`: only roles in the scope mappings reach tokens.
    #[serde(default = "yes")]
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "method",
    rename_all = "snake_case",
    deny_unknown_fields,
    rename_all_fields = "camelCase"
)]
pub enum ClientAuthenticationRepresentation {
    /// A public client: no credentials, PKCE required.
    #[default]
    #[serde(rename = "none")]
    Public,
    /// `client_secret_basic` or `client_secret_post` with a server-generated secret, or with
    /// `secret` when one is given.
    ClientSecret {
        /// Read-only: when the secret stops being accepted.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret_expires_at: Option<Timestamp>,
        /// Read-only: when the secret replaced by the last rotation stops being accepted.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        previous_secret_expires_at: Option<Timestamp>,
        /// Write-only: replaces the secret at once, without a grace period for the old one.
        #[serde(default, skip_serializing)]
        secret: Option<ProvidedSecret>,
    },
    /// `private_key_jwt` with the keys at `jwks_uri` or in the JWK Set `jwks`.
    PrivateKeyJwt {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        jwks_uri: Option<Url>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        jwks: Option<Value>,
    },
    /// `tls_client_auth` (RFC 8705): a TLS client certificate naming the client as `identity`
    /// says (a subject DN in RFC 4514 form, or one subject alternative name).
    TlsClientAuth { identity: CertificateIdentity },
    /// `self_signed_tls_client_auth`: a TLS client certificate found in the `x5c` of the keys
    /// at `jwks_uri` or in the JWK Set `jwks`.
    SelfSignedTlsClientAuth {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        jwks_uri: Option<Url>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        jwks: Option<Value>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScopeBindingRepresentation {
    /// Always applied.
    Default,
    /// Applied when requested.
    Optional,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent switches of the JSON representation"
)]
pub struct OidcRepresentation {
    /// `grant_type` values.
    pub grant_types: BTreeSet<String>,
    /// Compared exactly.
    pub redirect_uris: BTreeSet<Url>,
    pub post_logout_redirect_uris: BTreeSet<Url>,
    /// `also_redirect_uris` allows the redirect URIs after logout too.
    #[serde(default)]
    pub post_logout_redirects: PostLogoutRedirectsRepresentation,
    /// `None`: the origins of the redirect URIs.
    pub web_origins: Option<BTreeSet<WebOrigin>>,
    /// PKCE for a confidential client (always required for public ones).
    pub require_pkce: bool,
    pub require_par: bool,
    pub require_dpop: bool,
    /// Tokens are bound to the TLS client certificate of the token request (RFC 8705).
    #[serde(default)]
    pub require_certificate_binding: bool,
    pub access_token_format: AccessTokenFormatRepresentation,
    /// `keycloak_compatible` adds `azp` and `typ: "Bearer"` to access tokens.
    #[serde(default)]
    pub access_token_profile: AccessTokenProfileRepresentation,
    /// Lets the client drive logins through the headless JSON API (first-party clients only).
    #[serde(default)]
    pub headless_login: bool,
    pub frontchannel_logout_url: Option<Url>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backchannel_logout: Option<BackchannelLogoutRepresentation>,
    /// `None`: the realm's lifespan.
    pub access_token_lifespan_seconds: Option<u64>,
    /// `None`: the realm's algorithm.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_algorithm: Option<SigningAlgorithm>,
    /// `acr` values and the levels of authentication they stand for; empty: the realm's.
    pub acr_levels: AcrLevels,
    /// Asked for when a request names no `acr` values.
    pub default_acr_values: Vec<AcrValue>,
    /// `enabled` lets the client exchange tokens of administrators holding `impersonation` for
    /// tokens of the users they act for.
    #[serde(default)]
    pub impersonation: ImpersonationRepresentation,
    /// `same_session` lets token exchange give the client refresh tokens bound to the subject
    /// token's session.
    #[serde(default)]
    pub exchanged_refresh_tokens: ExchangedRefreshTokensRepresentation,
    /// Signed request objects (RFC 9101), verified with the client's `private_key_jwt` keys.
    #[serde(default)]
    pub request_objects: RequestObjectsRepresentation,
    /// Backchannel authentication (CIBA).
    #[serde(default)]
    pub ciba: ClientCibaRepresentation,
    /// Signs JWT-secured authorization responses (JARM); `None`: the realm's algorithm.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_response_algorithm: Option<SigningAlgorithm>,
    /// The resources (RFC 8707) the client may ask tokens for: absolute URIs without a fragment,
    /// compared exactly.
    #[serde(default)]
    pub allowed_resources: BTreeSet<ResourceIndicator>,
    /// Aliases of the identity providers whose assertions the client may exchange with the JWT
    /// bearer grant.
    #[serde(default)]
    pub assertion_providers: BTreeSet<Alias>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct RequestObjectsRepresentation {
    /// Every authorization request comes as a request object, directly or pushed.
    pub required: bool,
    /// The only algorithm they may be signed with; `None`: any asymmetric one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_algorithm: Option<SigningAlgorithm>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct ClientCibaRepresentation {
    /// `None`: the realm's mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery_mode: Option<CibaDeliveryMode>,
    /// Where the ping mode tells the client that a request was decided.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notification_endpoint: Option<Url>,
}

impl From<&ClientCiba> for ClientCibaRepresentation {
    fn from(ciba: &ClientCiba) -> Self {
        Self {
            delivery_mode: ciba.delivery_mode,
            notification_endpoint: ciba.notification_endpoint.clone(),
        }
    }
}

impl From<ClientCibaRepresentation> for ClientCiba {
    fn from(ciba: ClientCibaRepresentation) -> Self {
        Self {
            delivery_mode: ciba.delivery_mode,
            notification_endpoint: ciba.notification_endpoint,
        }
    }
}

impl From<RequestObjects> for RequestObjectsRepresentation {
    fn from(objects: RequestObjects) -> Self {
        Self {
            required: objects.requirement == RequestObjectRequirement::Required,
            signing_algorithm: objects.signing_algorithm.map(Into::into),
        }
    }
}

impl From<RequestObjectsRepresentation> for RequestObjects {
    fn from(objects: RequestObjectsRepresentation) -> Self {
        Self {
            requirement: if objects.required {
                RequestObjectRequirement::Required
            } else {
                RequestObjectRequirement::Optional
            },
            signing_algorithm: objects.signing_algorithm.map(Into::into),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExchangedRefreshTokensRepresentation {
    #[default]
    Disabled,
    SameSession,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImpersonationRepresentation {
    #[default]
    Disabled,
    Enabled,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PostLogoutRedirectsRepresentation {
    #[default]
    Listed,
    AlsoRedirectUris,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccessTokenProfileRepresentation {
    #[default]
    Standard,
    KeycloakCompatible,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccessTokenFormatRepresentation {
    #[default]
    Full,
    /// Only claims of mappers targeting lightweight tokens.
    Lightweight,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackchannelLogoutRepresentation {
    pub url: Url,
    /// Include `sid` in logout tokens.
    #[serde(default = "yes")]
    pub session_required: bool,
    #[serde(default)]
    pub revoke_offline_sessions: bool,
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

impl Default for OidcRepresentation {
    fn default() -> Self {
        Self::from(&OidcSettings::default())
    }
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

impl From<&ClientAuthentication> for ClientAuthenticationRepresentation {
    fn from(authentication: &ClientAuthentication) -> Self {
        match authentication {
            ClientAuthentication::None => Self::Public,
            ClientAuthentication::ClientSecret(secret) => Self::ClientSecret {
                secret_expires_at: secret.current.expires_at,
                previous_secret_expires_at: secret
                    .previous
                    .as_ref()
                    .and_then(|previous| previous.expires_at),
                secret: None,
            },
            ClientAuthentication::PrivateKeyJwt(JwksSource::Url(url)) => Self::PrivateKeyJwt {
                jwks_uri: Some(url.clone()),
                jwks: None,
            },
            ClientAuthentication::PrivateKeyJwt(JwksSource::Inline(jwks)) => Self::PrivateKeyJwt {
                jwks_uri: None,
                jwks: serde_json::from_str(jwks).ok(),
            },
            ClientAuthentication::TlsClientAuth(identity) => Self::TlsClientAuth {
                identity: identity.clone(),
            },
            ClientAuthentication::SelfSignedTlsClientAuth(JwksSource::Url(url)) => {
                Self::SelfSignedTlsClientAuth {
                    jwks_uri: Some(url.clone()),
                    jwks: None,
                }
            }
            ClientAuthentication::SelfSignedTlsClientAuth(JwksSource::Inline(jwks)) => {
                Self::SelfSignedTlsClientAuth {
                    jwks_uri: None,
                    jwks: serde_json::from_str(jwks).ok(),
                }
            }
        }
    }
}

impl From<ScopeBinding> for ScopeBindingRepresentation {
    fn from(binding: ScopeBinding) -> Self {
        match binding {
            ScopeBinding::Default => Self::Default,
            ScopeBinding::Optional => Self::Optional,
        }
    }
}

impl From<ScopeBindingRepresentation> for ScopeBinding {
    fn from(binding: ScopeBindingRepresentation) -> Self {
        match binding {
            ScopeBindingRepresentation::Default => Self::Default,
            ScopeBindingRepresentation::Optional => Self::Optional,
        }
    }
}

impl From<&OidcSettings> for OidcRepresentation {
    fn from(oidc: &OidcSettings) -> Self {
        Self {
            grant_types: oidc
                .grant_types
                .iter()
                .map(|grant| grant.as_str().to_owned())
                .collect(),
            redirect_uris: oidc.redirect_uris.clone(),
            post_logout_redirect_uris: oidc.post_logout_redirect_uris.clone(),
            post_logout_redirects: match oidc.post_logout_redirects {
                PostLogoutRedirects::Listed => PostLogoutRedirectsRepresentation::Listed,
                PostLogoutRedirects::AlsoRedirectUris => {
                    PostLogoutRedirectsRepresentation::AlsoRedirectUris
                }
            },
            web_origins: match &oidc.web_origins {
                WebOrigins::FromRedirectUris => None,
                WebOrigins::Listed(origins) => Some(origins.clone()),
            },
            require_pkce: oidc.require_pkce,
            require_par: oidc.require_par,
            require_dpop: oidc.require_dpop,
            require_certificate_binding: oidc.certificate_binding == CertificateBinding::Required,
            headless_login: oidc.headless_login == HeadlessLogin::Enabled,
            access_token_format: match oidc.access_token_format {
                AccessTokenFormat::Full => AccessTokenFormatRepresentation::Full,
                AccessTokenFormat::Lightweight => AccessTokenFormatRepresentation::Lightweight,
            },
            access_token_profile: match oidc.access_token_profile {
                AccessTokenProfile::Standard => AccessTokenProfileRepresentation::Standard,
                AccessTokenProfile::KeycloakCompatible => {
                    AccessTokenProfileRepresentation::KeycloakCompatible
                }
            },
            frontchannel_logout_url: oidc.frontchannel_logout_url.clone(),
            backchannel_logout: oidc.backchannel_logout.as_ref().map(|logout| {
                BackchannelLogoutRepresentation {
                    url: logout.url.clone(),
                    session_required: logout.session_required,
                    revoke_offline_sessions: logout.revoke_offline_sessions,
                }
            }),
            access_token_lifespan_seconds: oidc.access_token_lifespan.map(seconds),
            signature_algorithm: oidc.signature_algorithm.map(Into::into),
            acr_levels: oidc.acr_levels.clone(),
            default_acr_values: oidc.default_acr_values.clone(),
            impersonation: match oidc.impersonation {
                ImpersonationExchange::Disabled => ImpersonationRepresentation::Disabled,
                ImpersonationExchange::Enabled => ImpersonationRepresentation::Enabled,
            },
            exchanged_refresh_tokens: match oidc.exchanged_refresh_tokens {
                ExchangedRefreshTokens::Disabled => ExchangedRefreshTokensRepresentation::Disabled,
                ExchangedRefreshTokens::SameSession => {
                    ExchangedRefreshTokensRepresentation::SameSession
                }
            },
            request_objects: oidc.request_objects.into(),
            ciba: (&oidc.ciba).into(),
            authorization_response_algorithm: oidc.authorization_response_algorithm.map(Into::into),
            allowed_resources: oidc.allowed_resources.clone(),
            assertion_providers: oidc.assertion_providers.clone(),
        }
    }
}

impl OidcRepresentation {
    fn settings(self) -> Validated<OidcSettings> {
        let (known, unknown): (Vec<_>, Vec<_>) = self
            .grant_types
            .iter()
            .map(|name| GrantType::parse(name).ok_or(name))
            .partition(Result::is_ok);
        let errors = unknown
            .into_iter()
            .filter_map(Result::err)
            .map(|name| {
                Refused::new(field::GRANT_TYPES, Invalid::Unsupported)
                    .with_parameters([name.clone()])
            })
            .chain(
                self.access_token_lifespan_seconds
                    .and_then(|lifespan| positive(field::ACCESS_TOKEN_LIFESPAN, lifespan)),
            )
            .map(|error| error.within(field::OIDC));
        let settings = OidcSettings {
            grant_types: known.into_iter().filter_map(Result::ok).collect(),
            redirect_uris: self.redirect_uris,
            post_logout_redirect_uris: self.post_logout_redirect_uris,
            post_logout_redirects: match self.post_logout_redirects {
                PostLogoutRedirectsRepresentation::Listed => PostLogoutRedirects::Listed,
                PostLogoutRedirectsRepresentation::AlsoRedirectUris => {
                    PostLogoutRedirects::AlsoRedirectUris
                }
            },
            web_origins: self
                .web_origins
                .map_or(WebOrigins::FromRedirectUris, WebOrigins::Listed),
            require_pkce: self.require_pkce,
            require_par: self.require_par,
            require_dpop: self.require_dpop,
            certificate_binding: if self.require_certificate_binding {
                CertificateBinding::Required
            } else {
                CertificateBinding::Disabled
            },
            headless_login: if self.headless_login {
                HeadlessLogin::Enabled
            } else {
                HeadlessLogin::Disabled
            },
            access_token_format: match self.access_token_format {
                AccessTokenFormatRepresentation::Full => AccessTokenFormat::Full,
                AccessTokenFormatRepresentation::Lightweight => AccessTokenFormat::Lightweight,
            },
            access_token_profile: match self.access_token_profile {
                AccessTokenProfileRepresentation::Standard => AccessTokenProfile::Standard,
                AccessTokenProfileRepresentation::KeycloakCompatible => {
                    AccessTokenProfile::KeycloakCompatible
                }
            },
            frontchannel_logout_url: self.frontchannel_logout_url,
            backchannel_logout: self.backchannel_logout.map(|logout| BackchannelLogout {
                url: logout.url,
                session_required: logout.session_required,
                revoke_offline_sessions: logout.revoke_offline_sessions,
            }),
            access_token_lifespan: self.access_token_lifespan_seconds.map(from_seconds),
            signature_algorithm: self.signature_algorithm.map(Into::into),
            acr_levels: self.acr_levels,
            default_acr_values: self.default_acr_values,
            impersonation: match self.impersonation {
                ImpersonationRepresentation::Disabled => ImpersonationExchange::Disabled,
                ImpersonationRepresentation::Enabled => ImpersonationExchange::Enabled,
            },
            exchanged_refresh_tokens: match self.exchanged_refresh_tokens {
                ExchangedRefreshTokensRepresentation::Disabled => ExchangedRefreshTokens::Disabled,
                ExchangedRefreshTokensRepresentation::SameSession => {
                    ExchangedRefreshTokens::SameSession
                }
            },
            request_objects: self.request_objects.into(),
            ciba: self.ciba.into(),
            authorization_response_algorithm: self.authorization_response_algorithm.map(Into::into),
            allowed_resources: self.allowed_resources,
            assertion_providers: self.assertion_providers,
        };
        validated(settings, errors)
    }
}

impl ClientAuthenticationRepresentation {
    /// `current` when the method stays secret authentication, otherwise the new method; a
    /// client switching to secrets gets `fresh_secret` (and without one must be given a
    /// secret), and a given secret always replaces the stored one.
    fn authentication(
        self,
        current: ClientAuthentication,
        fresh_secret: Option<&SecretHash>,
    ) -> Result<ClientAuthentication, Refused> {
        match (self, current) {
            (Self::Public, _) => Ok(ClientAuthentication::None),
            (
                Self::ClientSecret {
                    secret: Some(given),
                    ..
                },
                _,
            ) => Ok(secret_authentication(hash_secret(given.expose()))),
            (Self::ClientSecret { .. }, current @ ClientAuthentication::ClientSecret(_)) => {
                Ok(current)
            }
            (Self::ClientSecret { .. }, _) => fresh_secret
                .map(|fresh| secret_authentication(fresh.clone()))
                .ok_or_else(|| Refused::new(field::AUTHENTICATION, Refusal::SecretRequired)),
            (Self::PrivateKeyJwt { jwks_uri, jwks }, _) => {
                key_source(jwks_uri, jwks).map(ClientAuthentication::PrivateKeyJwt)
            }
            (Self::SelfSignedTlsClientAuth { jwks_uri, jwks }, _) => {
                key_source(jwks_uri, jwks).map(ClientAuthentication::SelfSignedTlsClientAuth)
            }
            (Self::TlsClientAuth { identity }, _) => {
                let valid = match &identity {
                    CertificateIdentity::SubjectDn(subject) => {
                        subject.parse::<DistinguishedName>().is_ok()
                    }
                    _ => true,
                };
                if valid {
                    Ok(ClientAuthentication::TlsClientAuth(identity))
                } else {
                    Err(Refused::new(
                        field::IDENTITY,
                        Invalid::Malformed {
                            reason: field::SUBJECT_DN_SYNTAX.to_owned(),
                        },
                    )
                    .within(field::AUTHENTICATION))
                }
            }
        }
    }
}

/// The keys at `jwks_uri` or in the JWK Set `jwks`; exactly one of them.
fn key_source(jwks_uri: Option<Url>, jwks: Option<Value>) -> Result<JwksSource, Refused> {
    match (jwks_uri, jwks) {
        (Some(url), None) => Ok(JwksSource::Url(url)),
        (None, Some(jwks)) => serde_json::from_value::<JwkSet>(jwks.clone())
            .map(|_| JwksSource::Inline(jwks.to_string()))
            .map_err(|err| {
                Refused::new(
                    field::JWKS,
                    Invalid::Malformed {
                        reason: err.to_string(),
                    },
                )
                .within(field::AUTHENTICATION)
            }),
        _ => Err(Refused::new(field::AUTHENTICATION, Refusal::OneKeySource)),
    }
}

fn secret_authentication(hash: SecretHash) -> ClientAuthentication {
    ClientAuthentication::ClientSecret(ClientSecret::new(StoredSecret {
        hash,
        expires_at: None,
    }))
}

impl ClientRepresentation {
    /// `base` with this representation applied. Client scopes are kept when unset; protocol
    /// mappers and scope mappings are not part of the representation and stay unchanged.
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
            (None, oidc) => oidc
                .unwrap_or_default()
                .settings()
                .map(|oidc| ClientProtocol::OpenIdConnect(Box::new(oidc))),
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

#[cfg(test)]
mod tests {
    use kc_crypto::{hash_secret, verify_secret};
    use kc_model::{MIN_PROVIDED_SECRET_CHARS, RealmId, TenantContext, TenantId};
    use serde_json::json;

    use super::*;

    fn base() -> Client {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        Client::new(ClientId::generate(), realm, "web".parse().unwrap())
    }

    fn representation(json: Value) -> ClientRepresentation {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn switching_to_secrets_issues_the_fresh_secret_once() {
        let fresh = hash_secret("fresh");
        let confidential = representation(json!({
            "clientId": "backend",
            "authentication": {"method": "client_secret"},
            "oidc": {"grantTypes": ["client_credentials"]},
        }));
        let current = |client: &Client| client.authentication.current_secret().cloned();
        let applied = confidential.clone().apply(base(), Some(&fresh)).unwrap();
        assert_eq!(current(&applied).map(|secret| secret.hash), Some(fresh));
        assert_eq!(applied.client_id, "backend");
        let again = confidential
            .apply(applied.clone(), Some(&hash_secret("other")))
            .unwrap();
        assert_eq!(again.authentication, applied.authentication);
        assert_eq!(
            ClientRepresentation::from(&again).authentication,
            ClientAuthenticationRepresentation::ClientSecret {
                secret_expires_at: None,
                previous_secret_expires_at: None,
                secret: None,
            }
        );
    }

    #[test]
    fn given_secrets_replace_the_stored_one_and_stay_hidden() {
        let given = "g".repeat(MIN_PROVIDED_SECRET_CHARS);
        let with_secret = |secret: &str| {
            json!({
                "clientId": "backend",
                "authentication": {"method": "client_secret", "secret": secret},
                "oidc": {"grantTypes": ["client_credentials"]},
            })
        };
        let applied = representation(with_secret(&given))
            .apply(base(), Some(&hash_secret("fresh")))
            .unwrap();
        let ClientAuthentication::ClientSecret(stored) = &applied.authentication else {
            panic!("expected secret authentication");
        };
        assert!(verify_secret(&stored.current.hash, &given));
        assert!(stored.previous.is_none());
        let shown = serde_json::to_value(ClientRepresentation::from(&applied)).unwrap();
        assert_eq!(shown["authentication"], json!({"method": "client_secret"}));
        assert!(serde_json::from_value::<ClientRepresentation>(with_secret("short")).is_err());
    }

    #[test]
    fn invalid_fields_are_reported_together() {
        let invalid = representation(json!({
            "clientId": "web",
            "authentication": {"method": "private_key_jwt"},
            "oidc": {"grantTypes": ["password"], "accessTokenLifespanSeconds": 0},
        }));
        let fields: Vec<String> = invalid
            .apply(base(), Some(&hash_secret("x")))
            .unwrap_err()
            .into_iter()
            .map(|e| e.at().to_string())
            .collect();
        assert_eq!(
            fields,
            [
                "authentication",
                "oidc.grantTypes",
                "oidc.accessTokenLifespanSeconds"
            ]
        );
    }

    #[test]
    fn model_invariants_are_reported_on_the_oidc_settings() {
        let public_service = representation(json!({
            "clientId": "web",
            "oidc": {"grantTypes": ["client_credentials"]},
        }));
        let errors = public_service
            .apply(base(), Some(&hash_secret("x")))
            .unwrap_err();
        assert_eq!(errors[0].at().to_string(), "oidc");
    }

    #[test]
    fn inline_key_sets_must_be_jwk_sets() {
        let invalid = representation(json!({
            "clientId": "web",
            "authentication": {"method": "private_key_jwt", "jwks": {"no": "keys"}},
            "oidc": {"grantTypes": ["client_credentials"]},
        }));
        assert_eq!(
            invalid.apply(base(), Some(&hash_secret("x"))).unwrap_err()[0]
                .at()
                .to_string(),
            "authentication.jwks"
        );
    }

    #[test]
    fn allowed_resources_are_absolute_uris_without_fragments() {
        const CLIENT: &str = "web";
        const REDIRECT_URI: &str = "https://app.example.com/cb";
        const ORDERS: &str = "https://orders.example.com/api";
        const RELATIVE: &str = "/api";
        const WITH_FRAGMENT: &str = "https://orders.example.com/api#v1";
        const SECRET: &str = "fresh";
        let with_resources = |resources: Value| {
            json!({
                "clientId": CLIENT,
                "oidc": {"redirectUris": [REDIRECT_URI], "allowedResources": resources},
            })
        };
        let applied = representation(with_resources(json!([ORDERS])))
            .apply(base(), Some(&hash_secret(SECRET)))
            .unwrap();
        assert_eq!(
            applied.oidc().unwrap().allowed_resources,
            BTreeSet::from([ResourceIndicator::parse(ORDERS).unwrap()])
        );
        let shown = serde_json::to_value(ClientRepresentation::from(&applied)).unwrap();
        assert_eq!(shown["oidc"]["allowedResources"], json!([ORDERS]));
        for invalid in [RELATIVE, WITH_FRAGMENT] {
            assert!(
                serde_json::from_value::<ClientRepresentation>(with_resources(json!([invalid])))
                    .is_err(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn unset_scopes_are_kept() {
        let scope = ClientScopeId::generate();
        let client = base().with_scope(scope, ScopeBinding::Optional);
        let applied = representation(
            json!({"clientId": "web", "oidc": {"redirectUris": ["https://app.example.com/cb"]}}),
        )
        .apply(client, Some(&hash_secret("x")))
        .unwrap();
        assert_eq!(
            applied.client_scopes,
            BTreeMap::from([(scope, ScopeBinding::Optional)])
        );
    }
}
