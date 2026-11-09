use std::collections::BTreeSet;

use kc_model::validation::{FieldPath, Validated};
use kc_model::{
    ClaimPath, ClientIdentifier, OAuth2Endpoints, OAuth2ProviderConfig,
    ProviderClientAuthentication, ProviderPrompt, ScopeName, TokenParameters, UserClaims,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::representation::yes;

use super::authentication::ProviderAuthenticationRepresentation;
use super::kept_secrets::client_authentication;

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

impl OAuth2ProviderRepresentation {
    pub(super) fn settings(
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
