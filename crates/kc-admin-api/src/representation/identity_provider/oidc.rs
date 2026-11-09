use std::collections::BTreeSet;
use std::time::Duration;

use kc_model::validation::{FieldPath, Refused, Rule, Validated, validated};
use kc_model::{
    ClientIdentifier, Invalid, OidcEndpoints, OidcProviderConfig, ProviderClientAuthentication,
    ProviderEndpoints, ProviderLogout, ProviderPrompt, ProviderResponseMode, ScopeName,
    TokenParameters,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::representation::{AssertionGrantsRepresentation, yes};
use crate::vocabulary::field;
use crate::vocabulary::limit::CLOCK_SKEW_SECONDS;

use super::authentication::ProviderAuthenticationRepresentation;
use super::kept_secrets::client_authentication;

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

impl OidcProviderRepresentation {
    pub(super) fn settings(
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
