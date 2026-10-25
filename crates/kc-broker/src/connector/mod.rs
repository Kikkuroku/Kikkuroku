mod oauth2;
mod oidc;
mod token;
mod user;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use kc_model::{
    BrokerSession, IdentityProvider, IdentityProviderConfig, ProviderId, Secret, Timestamp,
};
use kc_oidc::vocabulary::param;
use kc_oidc::{Issuer, Params};
use kc_storage::BrokerMatch;
use url::Url;

pub use self::oauth2::OAuth2Connector;
pub use self::oidc::OidcConnector;
use crate::error::{BrokerError, BrokerResult};
use crate::identity::BrokeredIdentity;

/// What sending the browser to a provider needs.
#[derive(Debug, Clone, Copy)]
pub struct LoginStart<'a> {
    pub provider: &'a IdentityProvider,
    /// The broker endpoint the provider sends the browser back to.
    pub redirect_uri: &'a Url,
    pub state: &'a str,
    pub nonce: &'a str,
    /// The PKCE `S256` challenge of [`LoginCallback::code_verifier`].
    pub code_challenge: &'a str,
    pub login_hint: Option<&'a str>,
}

/// The provider's answer, as it reached the broker endpoint.
#[derive(Debug, Clone, Copy)]
pub struct LoginCallback<'a> {
    pub provider: &'a IdentityProvider,
    pub redirect_uri: &'a Url,
    /// The query parameters of the answer.
    pub params: &'a Params,
    /// The `nonce` sent with the login.
    pub nonce: &'a str,
    pub code_verifier: &'a Secret,
    /// The realm, for client assertions: its keys and the time.
    pub realm: Issuer<'a>,
}

/// What logging the browser out at a provider needs.
#[derive(Debug, Clone, Copy)]
pub struct LogoutStart<'a> {
    pub provider: &'a IdentityProvider,
    /// The provider session the user session came from.
    pub session: &'a BrokerSession,
    /// Where the provider sends the browser back to.
    pub redirect_uri: &'a Url,
    pub state: &'a str,
}

/// A back-channel logout request a provider sent.
#[derive(Debug, Clone, Copy)]
pub struct LogoutNotice<'a> {
    pub provider: &'a IdentityProvider,
    /// The logout token it posted.
    pub token: &'a str,
    pub now: Timestamp,
}

/// Talks to one kind of identity provider.
#[async_trait]
pub trait IdentityProviderConnector: Send + Sync {
    /// Where the browser signs in at the provider.
    async fn authorization_url(&self, start: &LoginStart<'_>) -> BrokerResult<Url>;

    /// The identity the provider vouches for in its answer.
    async fn identity(&self, callback: &LoginCallback<'_>) -> BrokerResult<BrokeredIdentity>;

    /// Where the browser logs out at the provider before it comes back; `None` when logging
    /// out of the realm leaves the provider's session alone.
    async fn logout_url(&self, _logout: &LogoutStart<'_>) -> BrokerResult<Option<Url>> {
        Ok(None)
    }

    /// The provider sessions a back-channel logout request ends; providers that log users out
    /// that way only.
    async fn logged_out(&self, notice: &LogoutNotice<'_>) -> BrokerResult<BrokerMatch> {
        Err(BrokerError::invalid_request(format!(
            "{} sends no back-channel logouts",
            notice.provider.alias
        )))
    }
}

/// The provider's refusal of the login, when its answer carries one.
fn refusal(callback: &LoginCallback<'_>) -> Option<BrokerError> {
    let params = callback.params;
    params.get(param::ERROR).map(|error| {
        BrokerError::denied(format!(
            "{} refused the login: {error} {}",
            callback.provider.alias,
            params.get(param::ERROR_DESCRIPTION).unwrap_or_default()
        ))
    })
}

/// The connector of each kind of provider: OpenID Connect, OAuth 2.0 and registered custom
/// ones.
#[derive(Clone)]
pub struct Connectors {
    oidc: Arc<dyn IdentityProviderConnector>,
    oauth2: Option<Arc<dyn IdentityProviderConnector>>,
    custom: BTreeMap<ProviderId, Arc<dyn IdentityProviderConnector>>,
}

impl Connectors {
    pub fn new(oidc: Arc<dyn IdentityProviderConnector>) -> Self {
        Self {
            oidc,
            oauth2: None,
            custom: BTreeMap::new(),
        }
    }

    /// Signs users in through OAuth 2.0 providers with `connector`.
    #[must_use]
    pub fn with_oauth2(self, connector: Arc<dyn IdentityProviderConnector>) -> Self {
        Self {
            oauth2: Some(connector),
            ..self
        }
    }

    #[must_use]
    pub fn with_custom(
        self,
        provider: ProviderId,
        connector: Arc<dyn IdentityProviderConnector>,
    ) -> Self {
        Self {
            custom: self
                .custom
                .into_iter()
                .chain([(provider, connector)])
                .collect(),
            ..self
        }
    }

    /// The connector for `provider`, `None` for an unregistered kind.
    pub fn connector(&self, provider: &IdentityProvider) -> Option<&dyn IdentityProviderConnector> {
        match &provider.config {
            IdentityProviderConfig::Oidc(_) => Some(self.oidc.as_ref()),
            IdentityProviderConfig::OAuth2(_) => self.oauth2.as_deref(),
            IdentityProviderConfig::Custom(custom) => {
                self.custom.get(&custom.provider).map(AsRef::as_ref)
            }
        }
    }
}

impl fmt::Debug for Connectors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connectors")
            .field("custom", &self.custom.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}
