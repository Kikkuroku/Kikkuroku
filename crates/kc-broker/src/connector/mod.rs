mod oauth2;
mod oidc;
mod saml;
mod token;
mod user;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use kc_model::realm::SignatureAlgorithm;
use kc_model::vocabulary::separator;
use kc_model::{
    BrokerSession, IdentityProvider, IdentityProviderConfig, ProviderId, Secret, StringMap,
    Timestamp,
};
use kc_model::{Prompt, ProviderPrompt};
use kc_oidc::authorize::AuthorizationResponse;
use kc_oidc::vocabulary::{self, param};
use kc_oidc::{Issuer, Params};
use kc_storage::BrokerMatch;
use url::Url;

pub use self::oauth2::OAuth2Connector;
pub use self::oidc::OidcConnector;
pub use self::saml::{RequestedLogout, SamlConnector};
use crate::error::{BrokerError, BrokerResult};
use crate::identity::BrokeredIdentity;
use crate::tokens::ProviderTokens;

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
    /// What the client's authorization request asked the realm for in `prompt`.
    pub prompt: &'a BTreeSet<Prompt>,
    /// How recently the client wants the user to have authenticated (`max_age`).
    pub max_age: Option<Duration>,
    /// The realm, for signed requests: its issuer, keys and the time.
    pub realm: Issuer<'a>,
    /// The realm's signature algorithm, for signed requests without one of their own.
    pub algorithm: SignatureAlgorithm,
}

/// The `prompt` a login sends the provider, as `setting` says; `None` for none.
fn prompt(setting: &ProviderPrompt, requested: &BTreeSet<Prompt>) -> Option<String> {
    let values: Vec<&str> = match setting {
        ProviderPrompt::Unspecified => Vec::new(),
        ProviderPrompt::Requested => requested
            .iter()
            .copied()
            .filter(|value| !matches!(value, Prompt::None | Prompt::Create))
            .map(prompt_value)
            .collect(),
        ProviderPrompt::Always { values } => values.iter().copied().map(prompt_value).collect(),
    };
    (!values.is_empty()).then(|| values.join(separator::SPACE_DELIMITED))
}

fn prompt_value(value: Prompt) -> &'static str {
    match value {
        Prompt::None => vocabulary::prompt::NONE,
        Prompt::Login => vocabulary::prompt::LOGIN,
        Prompt::Consent => vocabulary::prompt::CONSENT,
        Prompt::SelectAccount => vocabulary::prompt::SELECT_ACCOUNT,
        Prompt::Create => vocabulary::prompt::CREATE,
    }
}

/// The provider's answer, as it reached the broker endpoint.
#[derive(Debug, Clone, Copy)]
pub struct LoginCallback<'a> {
    pub provider: &'a IdentityProvider,
    pub redirect_uri: &'a Url,
    /// The parameters of the answer: its query, or the form the browser posted.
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
    /// The notes of the ended user session.
    pub notes: &'a StringMap,
    /// Where the provider sends the browser back to, when the request names it.
    pub redirect_uri: &'a Url,
    pub state: &'a str,
    /// A fresh random value, for the request's ID.
    pub nonce: &'a str,
    /// The realm, for signed requests: its issuer, keys and the time.
    pub realm: Issuer<'a>,
    /// The realm's signature algorithm, for signed requests without one of their own.
    pub algorithm: SignatureAlgorithm,
}

/// A back-channel logout request a provider sent.
#[derive(Debug, Clone, Copy)]
pub struct LogoutNotice<'a> {
    pub provider: &'a IdentityProvider,
    /// The logout token it posted.
    pub token: &'a str,
    pub now: Timestamp,
}

/// What a verified logout token ends, and what makes it single-use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLogout {
    pub of: BrokerMatch,
    /// The token's `jti`.
    pub token_id: String,
    /// The last moment the token is accepted.
    pub usable_until: Timestamp,
}

/// What refreshing a user's tokens at a provider needs.
#[derive(Debug, Clone, Copy)]
pub struct TokenRefresh<'a> {
    pub provider: &'a IdentityProvider,
    pub refresh_token: &'a Secret,
    /// The realm, for client assertions: its keys and the time.
    pub realm: Issuer<'a>,
}

/// Talks to one kind of identity provider.
#[async_trait]
pub trait IdentityProviderConnector: Send + Sync {
    /// How the browser goes to sign in at the provider: redirected, or posting a form.
    async fn login_request(&self, start: &LoginStart<'_>) -> BrokerResult<AuthorizationResponse>;

    /// The identity the provider vouches for in its answer.
    async fn identity(&self, callback: &LoginCallback<'_>) -> BrokerResult<BrokeredIdentity>;

    /// How the browser logs out at the provider before it comes back: redirected, or posting
    /// a form; `None` when logging out of the realm leaves the provider's session alone.
    async fn logout_request(
        &self,
        _logout: &LogoutStart<'_>,
    ) -> BrokerResult<Option<AuthorizationResponse>> {
        Ok(None)
    }

    /// The tokens the provider issues for the refresh token, as kept; `None` for providers
    /// whose tokens are not refreshed. A refusal is [`BrokerErrorKind::Denied`].
    ///
    /// [`BrokerErrorKind::Denied`]: crate::BrokerErrorKind::Denied
    async fn refreshed(&self, _refresh: &TokenRefresh<'_>) -> BrokerResult<Option<ProviderTokens>> {
        Ok(None)
    }

    /// The provider sessions a back-channel logout request ends; providers that log users out
    /// that way only.
    async fn logged_out(&self, notice: &LogoutNotice<'_>) -> BrokerResult<VerifiedLogout> {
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

/// The connector of each kind of provider: OpenID Connect, OAuth 2.0, SAML 2.0 and registered
/// custom ones.
#[derive(Clone)]
pub struct Connectors {
    oidc: Arc<dyn IdentityProviderConnector>,
    oauth2: Option<Arc<dyn IdentityProviderConnector>>,
    saml: Option<Arc<dyn IdentityProviderConnector>>,
    custom: BTreeMap<ProviderId, Arc<dyn IdentityProviderConnector>>,
}

impl Connectors {
    pub fn new(oidc: Arc<dyn IdentityProviderConnector>) -> Self {
        Self {
            oidc,
            oauth2: None,
            saml: None,
            custom: BTreeMap::new(),
        }
    }

    /// Signs users in through SAML 2.0 providers with `connector`.
    #[must_use]
    pub fn with_saml(self, connector: Arc<dyn IdentityProviderConnector>) -> Self {
        Self {
            saml: Some(connector),
            ..self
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
            IdentityProviderConfig::Saml(_) => self.saml.as_deref(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompts_are_passed_on_or_fixed() {
        let requested = BTreeSet::from([Prompt::None, Prompt::Login]);
        assert_eq!(prompt(&ProviderPrompt::Unspecified, &requested), None);
        assert_eq!(
            prompt(&ProviderPrompt::Requested, &requested).as_deref(),
            Some(vocabulary::prompt::LOGIN)
        );
        assert_eq!(
            prompt(&ProviderPrompt::Requested, &BTreeSet::from([Prompt::None])),
            None
        );
        let always = ProviderPrompt::Always {
            values: BTreeSet::from([Prompt::SelectAccount]),
        };
        assert_eq!(
            prompt(&always, &requested).as_deref(),
            Some(vocabulary::prompt::SELECT_ACCOUNT)
        );
    }
}
