use std::collections::BTreeSet;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

use super::assertion::AssertionGrants;
use super::saml::SamlProviderConfig;
use crate::error::ValidationError;
use crate::names::{ClientIdentifier, ProviderId, ScopeName};
use crate::protocol_mapper::ClaimPath;
use crate::realm::SignatureAlgorithm;
use crate::secret::Secret;
use crate::vocabulary::{scope, token_request};
use crate::{Prompt, StringMap, serde_util};

/// How the realm talks to an identity provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IdentityProviderConfig {
    Oidc(Box<OidcProviderConfig>),
    /// A provider speaking OAuth 2.0 alone: who signed in comes from its user endpoint.
    #[serde(rename = "oauth2")]
    OAuth2(Box<OAuth2ProviderConfig>),
    /// A SAML 2.0 identity provider.
    Saml(Box<SamlProviderConfig>),
    /// Handled by the connector registered as `provider`.
    Custom(CustomProvider),
}

impl IdentityProviderConfig {
    pub fn oidc(&self) -> Option<&OidcProviderConfig> {
        match self {
            Self::Oidc(config) => Some(config),
            Self::OAuth2(_) | Self::Saml(_) | Self::Custom(_) => None,
        }
    }

    pub fn oauth2(&self) -> Option<&OAuth2ProviderConfig> {
        match self {
            Self::OAuth2(config) => Some(config),
            Self::Oidc(_) | Self::Saml(_) | Self::Custom(_) => None,
        }
    }

    pub fn saml(&self) -> Option<&SamlProviderConfig> {
        match self {
            Self::Saml(config) => Some(config),
            Self::Oidc(_) | Self::OAuth2(_) | Self::Custom(_) => None,
        }
    }

    /// How the realm authenticates to the provider's token endpoint, unless a custom connector
    /// decides.
    pub fn client_authentication(&self) -> Option<&ProviderClientAuthentication> {
        match self {
            Self::Oidc(config) => Some(&config.client_authentication),
            Self::OAuth2(config) => Some(&config.client_authentication),
            Self::Saml(_) | Self::Custom(_) => None,
        }
    }
}

impl From<OAuth2ProviderConfig> for IdentityProviderConfig {
    fn from(config: OAuth2ProviderConfig) -> Self {
        Self::OAuth2(Box::new(config))
    }
}

/// A provider speaking OAuth 2.0 without OpenID Connect: the realm redeems the code at its token
/// endpoint and reads who signed in from its user endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuth2ProviderConfig {
    pub endpoints: OAuth2Endpoints,
    /// The realm's client id at the provider.
    pub client_id: ClientIdentifier,
    pub client_authentication: ProviderClientAuthentication,
    pub scopes: BTreeSet<ScopeName>,
    /// Sends a PKCE `S256` challenge.
    pub pkce: bool,
    /// Where the user endpoint's answer names who signed in.
    pub claims: UserClaims,
    #[serde(default)]
    pub prompt: ProviderPrompt,
    #[serde(default)]
    pub token_parameters: TokenParameters,
}

/// Parameters the realm adds to its token requests at a provider, e.g. the `audience` or
/// `resource` some providers ask for. The token request's own parameters are reserved.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "StringMap", into = "StringMap")]
pub struct TokenParameters(StringMap);

const TOKEN_PARAMETER_FIELD: &str = "token parameter";

impl TokenParameters {
    pub fn parse(parameters: StringMap) -> Result<Self, ValidationError> {
        parameters.keys().try_for_each(|name| {
            if name.is_empty() {
                Err(ValidationError::empty(TOKEN_PARAMETER_FIELD))
            } else if token_request::RESERVED.contains(&name.as_str()) {
                Err(ValidationError::reserved(TOKEN_PARAMETER_FIELD))
            } else {
                Ok(())
            }
        })?;
        Ok(Self(parameters))
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
    }
}

impl TryFrom<StringMap> for TokenParameters {
    type Error = ValidationError;

    fn try_from(parameters: StringMap) -> Result<Self, Self::Error> {
        Self::parse(parameters)
    }
}

impl From<TokenParameters> for StringMap {
    fn from(parameters: TokenParameters) -> Self {
        parameters.0
    }
}

/// What logins through a provider ask it for in `prompt`.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProviderPrompt {
    /// Nothing: the provider decides.
    #[default]
    Unspecified,
    /// What the client's authorization request asked the realm for (never `none`: a login
    /// that reaches the provider shows pages).
    Requested,
    /// Always these values, e.g. `select_account` so users choose among their accounts there.
    Always { values: BTreeSet<Prompt> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuth2Endpoints {
    pub authorization: Url,
    pub token: Url,
    /// Answers JSON about the user the access token belongs to.
    pub user: Url,
}

/// Paths into a user endpoint's answer. The value at `subject` is the identity's stable key, a
/// number taken as its decimal text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserClaims {
    pub subject: ClaimPath,
    pub username: Option<ClaimPath>,
    pub email: Option<ClaimPath>,
    /// Without one, the provider's e-mail addresses count as unverified.
    pub email_verified: Option<ClaimPath>,
    /// The full name, split at its first space without `given_name` and `family_name`.
    pub name: Option<ClaimPath>,
    pub given_name: Option<ClaimPath>,
    pub family_name: Option<ClaimPath>,
}

impl From<OidcProviderConfig> for IdentityProviderConfig {
    fn from(config: OidcProviderConfig) -> Self {
        Self::Oidc(Box::new(config))
    }
}

impl From<SamlProviderConfig> for IdentityProviderConfig {
    fn from(config: SamlProviderConfig) -> Self {
        Self::Saml(Box::new(config))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomProvider {
    pub provider: ProviderId,
    pub config: StringMap,
}

/// An OpenID Provider the realm is a client of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcProviderConfig {
    /// The provider's issuer identifier. ID tokens must carry it as `iss`, byte for byte.
    pub issuer: String,
    pub endpoints: ProviderEndpoints,
    /// The realm's client id at the provider.
    pub client_id: ClientIdentifier,
    pub client_authentication: ProviderClientAuthentication,
    /// Requested besides `openid`.
    pub scopes: BTreeSet<ScopeName>,
    /// Sends a PKCE `S256` challenge.
    pub pkce: bool,
    /// Reads claims from the userinfo endpoint besides the ID token.
    pub userinfo: bool,
    /// Tolerated clock difference when checking the times in tokens.
    #[serde(with = "serde_util::secs")]
    pub clock_skew: Duration,
    #[serde(default)]
    pub logout: ProviderLogout,
    #[serde(default)]
    pub response_mode: ProviderResponseMode,
    #[serde(default)]
    pub prompt: ProviderPrompt,
    #[serde(default)]
    pub token_parameters: TokenParameters,
    #[serde(default)]
    pub assertion_grants: AssertionGrants,
}

/// How the provider answers the browser's login (OAuth 2.0 Multiple Response Type Encoding
/// Practices, Form Post Response Mode).
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderResponseMode {
    /// In the query of the redirect back.
    #[default]
    Query,
    /// In a form the browser posts back; the realm sends the browser on to its query form.
    FormPost,
}

/// What logging out of the realm does to the session at the provider the user signed in with.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderLogout {
    /// It stays.
    #[default]
    Kept,
    /// The browser logs out there too, at the provider's end-session endpoint (OpenID Connect
    /// RP-Initiated Logout 1.0), and comes back.
    Browser,
}

impl OidcProviderConfig {
    /// Discovered endpoints, `profile` and `email` scopes, PKCE, no userinfo request.
    #[expect(clippy::missing_panics_doc, reason = "built-in scope names are valid")]
    #[must_use]
    pub fn new(
        issuer: impl Into<String>,
        client_id: ClientIdentifier,
        client_authentication: ProviderClientAuthentication,
    ) -> Self {
        Self {
            issuer: issuer.into(),
            endpoints: ProviderEndpoints::Discovered,
            client_id,
            client_authentication,
            scopes: [scope::PROFILE, scope::EMAIL]
                .into_iter()
                .map(|name| ScopeName::parse(name).expect("built-in scope names are valid"))
                .collect(),
            pkce: true,
            userinfo: false,
            clock_skew: Duration::ZERO,
            logout: ProviderLogout::Kept,
            response_mode: ProviderResponseMode::Query,
            prompt: ProviderPrompt::Unspecified,
            token_parameters: TokenParameters::default(),
            assertion_grants: AssertionGrants::Refused,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderEndpoints {
    /// Read from the provider's discovery document (OpenID Connect Discovery 1.0).
    Discovered,
    Configured(Box<OidcEndpoints>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcEndpoints {
    pub authorization: Url,
    pub token: Url,
    pub jwks: Url,
    pub userinfo: Option<Url>,
    /// Where browsers log out (OpenID Connect RP-Initiated Logout 1.0).
    #[serde(default)]
    pub end_session: Option<Url>,
}

/// How the realm authenticates to the provider's token endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum ProviderClientAuthentication {
    ClientSecretBasic {
        secret: Secret,
    },
    ClientSecretPost {
        secret: Secret,
    },
    /// A client assertion (RFC 7523) signed with the realm's active key for `algorithm`; the
    /// provider reads the public key from the realm's JWKS.
    PrivateKeyJwt {
        algorithm: SignatureAlgorithm,
    },
    /// A client secret the realm signs for each request, as Sign in with Apple wants it: an
    /// ES256 JWT issued by `issuer` (e.g. a team id) about the realm's client, for the
    /// provider's issuer, signed with the key `key_id` the provider issued (`private_key`, a
    /// PKCS #8 PEM).
    SignedClientSecret {
        issuer: String,
        key_id: String,
        private_key: Secret,
    },
}

impl ProviderClientAuthentication {
    /// What the realm keeps secret for the method: the client secret or the private key.
    pub fn secret(&self) -> Option<&Secret> {
        match self {
            Self::ClientSecretBasic { secret } | Self::ClientSecretPost { secret } => Some(secret),
            Self::SignedClientSecret { private_key, .. } => Some(private_key),
            Self::PrivateKeyJwt { .. } => None,
        }
    }
}
