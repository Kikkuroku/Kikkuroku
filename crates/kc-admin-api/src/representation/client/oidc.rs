use std::collections::BTreeSet;

use kc_model::validation::{Refused, Validated, validated};
use kc_model::{
    AccessTokenFormat, AccessTokenProfile, AcrLevels, AcrValue, Alias, BackchannelLogout,
    CertificateBinding, GrantType, HeadlessLogin, OidcSettings, PostLogoutRedirects,
    ResourceIndicator, WebOrigin, WebOrigins,
};
use kc_model::{ExchangedRefreshTokens, ImpersonationExchange, Invalid};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::{
    AccessTokenFormatRepresentation, AccessTokenProfileRepresentation,
    BackchannelLogoutRepresentation, ClientCibaRepresentation, ClientEncryptionRepresentation,
    ExchangedRefreshTokensRepresentation, ImpersonationRepresentation,
    PostLogoutRedirectsRepresentation, RequestObjectsRepresentation,
};
use crate::representation::{SigningAlgorithm, from_seconds, positive, seconds};
use crate::vocabulary::field;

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
    /// tokens of the users they act for, users whose roles the administrators all supervise.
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
    /// ID tokens and user info encrypted for the client (JWE).
    #[serde(default)]
    pub encryption: ClientEncryptionRepresentation,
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
    /// Aliases of the identity providers whose stored tokens of a user the client may retrieve.
    #[serde(default)]
    pub stored_token_providers: BTreeSet<Alias>,
}

impl Default for OidcRepresentation {
    fn default() -> Self {
        Self::from(&OidcSettings::default())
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
            encryption: (&oidc.encryption).into(),
            authorization_response_algorithm: oidc.authorization_response_algorithm.map(Into::into),
            allowed_resources: oidc.allowed_resources.clone(),
            assertion_providers: oidc.assertion_providers.clone(),
            stored_token_providers: oidc.stored_token_providers.clone(),
        }
    }
}

impl OidcRepresentation {
    pub(super) fn settings(self) -> Validated<OidcSettings> {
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
        let encryption = self.encryption.encryption();
        let errors = errors.chain(
            encryption
                .as_ref()
                .err()
                .cloned()
                .map(|error| error.within(field::OIDC)),
        );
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
            encryption: encryption.unwrap_or_default(),
            authorization_response_algorithm: self.authorization_response_algorithm.map(Into::into),
            allowed_resources: self.allowed_resources,
            assertion_providers: self.assertion_providers,
            stored_token_providers: self.stored_token_providers,
            authorization: None,
        };
        validated(settings, errors)
    }
}
