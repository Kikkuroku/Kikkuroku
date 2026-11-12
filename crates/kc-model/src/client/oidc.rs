use std::collections::BTreeSet;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

use super::ClientEncryption;
use crate::acr::AcrLevels;
use crate::error::ValidationError;
use crate::jwe::JweAlgorithms;
use crate::names::{AcrValue, Alias, ResourceIndicator, WebOrigin};
use crate::realm::{CibaDeliveryMode, SignatureAlgorithm};
use crate::resource_server::ResourceServer;
use crate::serde_util;
use crate::vocabulary::grant_type;

const GRANT_TYPES_FIELD: &str = "grant types";
const REDIRECT_URIS_FIELD: &str = "redirect uris";
const POST_LOGOUT_REDIRECT_URIS_FIELD: &str = "post logout redirect uris";
const NOTIFICATION_ENDPOINT_FIELD: &str = "ciba notification endpoint";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcSettings {
    pub grant_types: BTreeSet<GrantType>,
    /// Compared exactly (no wildcards).
    pub redirect_uris: BTreeSet<Url>,
    pub post_logout_redirect_uris: BTreeSet<Url>,
    #[serde(default)]
    pub post_logout_redirects: PostLogoutRedirects,
    pub web_origins: WebOrigins,
    /// PKCE for confidential clients too (always required for public clients).
    pub require_pkce: bool,
    pub require_par: bool,
    pub require_dpop: bool,
    #[serde(default)]
    pub certificate_binding: CertificateBinding,
    pub access_token_format: AccessTokenFormat,
    #[serde(default)]
    pub access_token_profile: AccessTokenProfile,
    #[serde(default)]
    pub headless_login: HeadlessLogin,
    pub frontchannel_logout_url: Option<Url>,
    pub backchannel_logout: Option<BackchannelLogout>,
    #[serde(with = "serde_util::option_secs")]
    pub access_token_lifespan: Option<Duration>,
    pub signature_algorithm: Option<SignatureAlgorithm>,
    /// Replaces the realm's `acr` mapping when not empty.
    pub acr_levels: AcrLevels,
    /// Asked for when a request names no `acr` values.
    pub default_acr_values: Vec<AcrValue>,
    #[serde(default)]
    pub impersonation: ImpersonationExchange,
    #[serde(default)]
    pub exchanged_refresh_tokens: ExchangedRefreshTokens,
    #[serde(default)]
    pub request_objects: RequestObjects,
    #[serde(default)]
    pub encryption: ClientEncryption,
    #[serde(default)]
    pub ciba: ClientCiba,
    /// Signs JWT-secured authorization responses (JARM); the realm's algorithm when absent.
    #[serde(default)]
    pub authorization_response_algorithm: Option<SignatureAlgorithm>,
    /// The resources (RFC 8707) the client may ask tokens for, compared exactly.
    #[serde(default)]
    pub allowed_resources: BTreeSet<ResourceIndicator>,
    /// The identity providers whose assertions the client may exchange with the JWT bearer
    /// grant (RFC 7523 section 2.1), by alias.
    #[serde(default)]
    pub assertion_providers: BTreeSet<Alias>,
    /// The identity providers whose stored tokens of a user the client may retrieve, by alias.
    #[serde(default)]
    pub stored_token_providers: BTreeSet<Alias>,
    /// The client's settings as resource server, when it acts as one.
    #[serde(default)]
    pub authorization: Option<ResourceServer>,
}

/// How the client receives the tokens of backchannel authentication requests (CIBA).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientCiba {
    /// The realm's mode when absent.
    pub delivery_mode: Option<CibaDeliveryMode>,
    /// Where the ping mode tells the client that a request was decided (CIBA section 10.2).
    pub notification_endpoint: Option<Url>,
}

/// The signed request objects (RFC 9101) the client sends authorization requests in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestObjects {
    pub requirement: RequestObjectRequirement,
    /// The only algorithm they may be signed with; any asymmetric one when absent.
    pub signing_algorithm: Option<SignatureAlgorithm>,
    /// The only algorithms they may be encrypted for the realm with, when encrypted; any
    /// supported ones when absent.
    #[serde(default)]
    pub encryption: Option<JweAlgorithms>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestObjectRequirement {
    #[default]
    Optional,
    /// Every authorization request comes as a request object, directly or pushed.
    Required,
}

/// Whether the client's tokens are bound to the TLS client certificate of the token request
/// (RFC 8705 section 3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificateBinding {
    #[default]
    Disabled,
    /// Bound; token requests without a certificate are refused.
    Required,
}

/// Whether token exchange gives the client refresh tokens (`requested_token_type` of a refresh
/// token).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExchangedRefreshTokens {
    #[default]
    Disabled,
    /// Bound to the subject token's session, which has to be an online one.
    SameSession,
}

/// Whether the client may exchange a user's token for one of another user it acts for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpersonationExchange {
    #[default]
    Disabled,
    Enabled,
}

impl OidcSettings {
    /// Every URI browsers may be sent to after logout.
    pub fn post_logout_uris(&self) -> impl Iterator<Item = &Url> {
        let redirect_uris = match self.post_logout_redirects {
            PostLogoutRedirects::Listed => None,
            PostLogoutRedirects::AlsoRedirectUris => Some(&self.redirect_uris),
        };
        self.post_logout_redirect_uris
            .iter()
            .chain(redirect_uris.into_iter().flatten())
    }

    pub(crate) fn validate(&self, public_client: bool) -> Result<(), ValidationError> {
        super::uris::navigable(REDIRECT_URIS_FIELD, &self.redirect_uris)?;
        super::uris::navigable(
            POST_LOGOUT_REDIRECT_URIS_FIELD,
            &self.post_logout_redirect_uris,
        )?;
        let needs_redirect = self.grant_types.contains(&GrantType::AuthorizationCode);
        let confidential_only = [
            GrantType::ClientCredentials,
            GrantType::TokenExchange,
            GrantType::Ciba,
            GrantType::JwtBearer,
        ];
        if public_client
            && confidential_only
                .iter()
                .any(|grant| self.grant_types.contains(grant))
        {
            Err(ValidationError::malformed(
                GRANT_TYPES_FIELD,
                "public clients cannot use client credentials, token exchange, CIBA or JWT bearer \
                 assertions",
            ))
        } else if needs_redirect && self.redirect_uris.is_empty() {
            Err(ValidationError::malformed(
                REDIRECT_URIS_FIELD,
                "the authorization code grant needs a redirect URI",
            ))
        } else if self
            .redirect_uris
            .iter()
            .any(|uri| uri.fragment().is_some())
        {
            Err(ValidationError::malformed(
                REDIRECT_URIS_FIELD,
                "redirect URIs must not contain a fragment",
            ))
        } else if self.ciba.delivery_mode == Some(CibaDeliveryMode::Ping)
            && self.ciba.notification_endpoint.is_none()
        {
            Err(ValidationError::malformed(
                NOTIFICATION_ENDPOINT_FIELD,
                "the ping mode needs a notification endpoint",
            ))
        } else {
            Ok(())
        }
    }

    pub fn allowed_origins(&self) -> BTreeSet<WebOrigin> {
        match &self.web_origins {
            WebOrigins::FromRedirectUris => self
                .redirect_uris
                .iter()
                .filter_map(WebOrigin::of)
                .collect(),
            WebOrigins::Listed(origins) => origins.clone(),
        }
    }
}

impl Default for OidcSettings {
    fn default() -> Self {
        Self {
            grant_types: BTreeSet::from([GrantType::AuthorizationCode, GrantType::RefreshToken]),
            redirect_uris: BTreeSet::new(),
            post_logout_redirect_uris: BTreeSet::new(),
            post_logout_redirects: PostLogoutRedirects::Listed,
            web_origins: WebOrigins::default(),
            require_pkce: true,
            require_par: false,
            require_dpop: false,
            certificate_binding: CertificateBinding::Disabled,
            access_token_format: AccessTokenFormat::Full,
            access_token_profile: AccessTokenProfile::Standard,
            headless_login: HeadlessLogin::Disabled,
            frontchannel_logout_url: None,
            backchannel_logout: None,
            access_token_lifespan: None,
            signature_algorithm: None,
            acr_levels: AcrLevels::default(),
            default_acr_values: Vec::new(),
            impersonation: ImpersonationExchange::Disabled,
            exchanged_refresh_tokens: ExchangedRefreshTokens::Disabled,
            request_objects: RequestObjects::default(),
            encryption: ClientEncryption::default(),
            ciba: ClientCiba::default(),
            authorization_response_algorithm: None,
            allowed_resources: BTreeSet::new(),
            assertion_providers: BTreeSet::new(),
            stored_token_providers: BTreeSet::new(),
            authorization: None,
        }
    }
}

/// Whether the client may drive logins through the headless JSON API instead of a browser.
/// The client sees the user's credentials, so only first-party clients should enable it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeadlessLogin {
    #[default]
    Disabled,
    Enabled,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessTokenFormat {
    #[default]
    Full,
    /// Only claims of mappers that target lightweight access tokens; clients introspect the
    /// token for the rest.
    Lightweight,
}

/// Where browsers may go after logout.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostLogoutRedirects {
    /// Only the post-logout redirect URIs.
    #[default]
    Listed,
    /// Also the redirect URIs.
    AlsoRedirectUris,
}

/// Claims access tokens carry beyond RFC 9068.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessTokenProfile {
    /// RFC 9068: `client_id`, no `azp` and no `typ` claim.
    #[default]
    Standard,
    /// Also `azp` and `typ: "Bearer"`.
    KeycloakCompatible,
}

#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum GrantType {
    #[serde(rename = "authorization_code")]
    AuthorizationCode,
    #[serde(rename = "refresh_token")]
    RefreshToken,
    #[serde(rename = "client_credentials")]
    ClientCredentials,
    #[serde(rename = "urn:ietf:params:oauth:grant-type:device_code")]
    DeviceCode,
    #[serde(rename = "urn:openid:params:grant-type:ciba")]
    Ciba,
    #[serde(rename = "urn:ietf:params:oauth:grant-type:token-exchange")]
    TokenExchange,
    /// An identity provider's assertion as authorization grant (RFC 7523 section 2.1).
    #[serde(rename = "urn:ietf:params:oauth:grant-type:jwt-bearer")]
    JwtBearer,
    /// Permissions of a resource server for who asks, as a decision or a token naming them.
    #[serde(rename = "urn:ietf:params:oauth:grant-type:uma-ticket")]
    UmaTicket,
}

impl GrantType {
    pub const ALL: [Self; 8] = [
        Self::AuthorizationCode,
        Self::RefreshToken,
        Self::ClientCredentials,
        Self::DeviceCode,
        Self::Ciba,
        Self::TokenExchange,
        Self::JwtBearer,
        Self::UmaTicket,
    ];

    /// The `grant_type` parameter value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuthorizationCode => grant_type::AUTHORIZATION_CODE,
            Self::RefreshToken => grant_type::REFRESH_TOKEN,
            Self::ClientCredentials => grant_type::CLIENT_CREDENTIALS,
            Self::DeviceCode => grant_type::DEVICE_CODE,
            Self::Ciba => grant_type::CIBA,
            Self::TokenExchange => grant_type::TOKEN_EXCHANGE,
            Self::JwtBearer => grant_type::JWT_BEARER,
            Self::UmaTicket => grant_type::UMA_TICKET,
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|grant| grant.as_str() == value)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebOrigins {
    #[default]
    FromRedirectUris,
    Listed(BTreeSet<WebOrigin>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackchannelLogout {
    pub url: Url,
    /// Include the `sid` claim in logout tokens.
    pub session_required: bool,
    pub revoke_offline_sessions: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_origins_default_to_redirect_uri_origins() {
        let settings = OidcSettings {
            redirect_uris: BTreeSet::from([
                Url::parse("https://app.example.com/callback").unwrap(),
                Url::parse("com.example.app:/oauth").unwrap(),
            ]),
            ..OidcSettings::default()
        };
        let origins: Vec<String> = settings
            .allowed_origins()
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(origins, ["https://app.example.com"]);
    }

    #[test]
    fn grant_types_use_wire_names() {
        for grant in GrantType::ALL {
            assert_eq!(serde_json::to_value(grant).unwrap(), grant.as_str());
            assert_eq!(GrantType::parse(grant.as_str()), Some(grant));
        }
        assert_eq!(GrantType::DeviceCode.as_str(), grant_type::DEVICE_CODE);
    }
}
