use std::collections::BTreeSet;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::ValidationError;
use crate::names::WebOrigin;
use crate::realm::SignatureAlgorithm;
use crate::serde_util;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcSettings {
    pub grant_types: BTreeSet<GrantType>,
    /// Compared exactly (no wildcards).
    pub redirect_uris: BTreeSet<Url>,
    pub post_logout_redirect_uris: BTreeSet<Url>,
    pub web_origins: WebOrigins,
    /// PKCE for confidential clients too (always required for public clients).
    pub require_pkce: bool,
    pub require_par: bool,
    pub require_dpop: bool,
    pub frontchannel_logout_url: Option<Url>,
    pub backchannel_logout: Option<BackchannelLogout>,
    #[serde(with = "serde_util::option_secs")]
    pub access_token_lifespan: Option<Duration>,
    pub signature_algorithm: Option<SignatureAlgorithm>,
}

impl OidcSettings {
    pub(crate) fn validate(&self, public_client: bool) -> Result<(), ValidationError> {
        let needs_redirect = self.grant_types.contains(&GrantType::AuthorizationCode);
        let confidential_only = [GrantType::ClientCredentials, GrantType::TokenExchange];
        if public_client
            && confidential_only
                .iter()
                .any(|grant| self.grant_types.contains(grant))
        {
            Err(ValidationError::malformed(
                "grant types",
                "public clients cannot use client credentials or token exchange",
            ))
        } else if needs_redirect && self.redirect_uris.is_empty() {
            Err(ValidationError::malformed(
                "redirect uris",
                "the authorization code grant needs a redirect URI",
            ))
        } else if self
            .redirect_uris
            .iter()
            .any(|uri| uri.fragment().is_some())
        {
            Err(ValidationError::malformed(
                "redirect uris",
                "redirect URIs must not contain a fragment",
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
            web_origins: WebOrigins::default(),
            require_pkce: true,
            require_par: false,
            require_dpop: false,
            frontchannel_logout_url: None,
            backchannel_logout: None,
            access_token_lifespan: None,
            signature_algorithm: None,
        }
    }
}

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
        assert_eq!(
            serde_json::to_string(&GrantType::DeviceCode).unwrap(),
            "\"urn:ietf:params:oauth:grant-type:device_code\""
        );
    }
}
