use serde::{Deserialize, Serialize};
use url::Url;

use super::config::{
    IdentityProviderConfig, OAuth2Endpoints, OAuth2ProviderConfig, OidcProviderConfig,
    ProviderClientAuthentication, UserClaims,
};
use crate::names::{ClientIdentifier, ScopeName};
use crate::protocol_mapper::ClaimPath;
use crate::vocabulary::preset;

/// A well-known identity provider: configuring it needs only the realm's client credentials
/// there. Providers speaking OpenID Connect are configured by their issuer.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderPreset {
    /// OAuth 2.0; the user's public e-mail address, unverified.
    Github,
    Gitlab,
    Google,
    Linkedin,
}

impl ProviderPreset {
    /// The provider's configuration for the realm's client `client_id` there.
    #[expect(
        clippy::missing_panics_doc,
        reason = "the presets' URLs and paths are valid"
    )]
    #[must_use]
    pub fn config(
        self,
        client_id: ClientIdentifier,
        client_authentication: ProviderClientAuthentication,
    ) -> IdentityProviderConfig {
        let oidc = |issuer: &str| {
            IdentityProviderConfig::from(OidcProviderConfig::new(
                issuer,
                client_id.clone(),
                client_authentication.clone(),
            ))
        };
        let url = |url: &str| Url::parse(url).expect("preset URLs are valid");
        let path = |path: &str| ClaimPath::parse(path).expect("preset claim paths are valid");
        match self {
            Self::Github => OAuth2ProviderConfig {
                endpoints: OAuth2Endpoints {
                    authorization: url(preset::GITHUB_AUTHORIZATION),
                    token: url(preset::GITHUB_TOKEN),
                    user: url(preset::GITHUB_USER),
                },
                client_id,
                client_authentication,
                scopes: preset::GITHUB_SCOPES
                    .into_iter()
                    .map(|scope| ScopeName::parse(scope).expect("preset scopes are valid"))
                    .collect(),
                pkce: true,
                claims: UserClaims {
                    subject: path(preset::GITHUB_ID),
                    username: Some(path(preset::GITHUB_LOGIN)),
                    email: Some(path(preset::GITHUB_EMAIL)),
                    email_verified: None,
                    name: Some(path(preset::GITHUB_NAME)),
                    given_name: None,
                    family_name: None,
                },
            }
            .into(),
            Self::Gitlab => oidc(preset::GITLAB_ISSUER),
            Self::Google => oidc(preset::GOOGLE_ISSUER),
            Self::Linkedin => oidc(preset::LINKEDIN_ISSUER),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::realm::SignatureAlgorithm;

    #[test]
    fn presets_configure_the_kind_their_provider_speaks() {
        let authentication = ProviderClientAuthentication::PrivateKeyJwt {
            algorithm: SignatureAlgorithm::Rs256,
        };
        let client: ClientIdentifier = "realm".parse().unwrap();
        let github = ProviderPreset::Github.config(client.clone(), authentication.clone());
        let oauth2 = github.oauth2().unwrap();
        assert_eq!(oauth2.endpoints.user.as_str(), preset::GITHUB_USER);
        assert_eq!(oauth2.client_id, client);
        let google = ProviderPreset::Google.config(client, authentication);
        assert_eq!(google.oidc().unwrap().issuer, preset::GOOGLE_ISSUER);
    }
}
