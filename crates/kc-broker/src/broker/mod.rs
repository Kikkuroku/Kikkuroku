mod linking;
mod logging_out;
mod mapping;
mod signing_in;

use std::fmt;
use std::sync::Arc;

use kc_model::{Alias, AuthenticationSession, IdentityProvider, Realm, User};
use kc_oidc::Issuer;
use kc_oidc::authorize::AuthorizationResponse;
use kc_oidc::client_auth::NoRemoteJwks;
use kc_storage::TenantTransaction;
use url::Url;

use crate::connector::{Connectors, IdentityProviderConnector, OidcConnector};
use crate::error::{BrokerError, BrokerResult};
use crate::first_login::FirstLogin;
use crate::http::NoHttp;
use crate::mapper::{IdpMappers, RealmIdpMappers};
use crate::vocabulary::path;

/// What brokering works with in a request.
#[derive(Clone, Copy)]
pub struct BrokerContext<'a> {
    pub tx: &'a dyn TenantTransaction,
    pub realm: &'a Realm,
    /// The realm's issuer URL, its keys and the time.
    pub issuer: Issuer<'a>,
}

impl fmt::Debug for BrokerContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrokerContext")
            .field("realm", &self.realm.name)
            .field("issuer", &self.issuer.url)
            .finish_non_exhaustive()
    }
}

/// A login sent to a provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Started {
    /// The authentication session remembering the login; it has to be saved.
    pub session: AuthenticationSession,
    /// How the browser goes to sign in at the provider.
    pub to: AuthorizationResponse,
}

/// How a brokered login goes on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Arrival {
    /// Signed in as this user, whose account is linked to the identity.
    SignedIn(Box<User>),
    /// No account is linked to the identity yet: the first broker login flow creates or finds
    /// one, and [`Broker::complete`] ends it.
    FirstLogin(Box<FirstLogin>),
    Refused(Refusal),
}

/// Why a brokered login cannot complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Refusal {
    /// The account is disabled.
    UserDisabled,
    /// The account is linked to another identity of the same provider, or the identity to
    /// another account.
    AlreadyLinked,
}

/// Signs users in through identity providers: the connectors talk to the providers, the
/// mappers shape the accounts.
#[derive(Clone)]
pub struct Broker {
    connectors: Connectors,
    mappers: IdpMappers,
}

/// Without outbound HTTP every provider is unavailable.
impl Default for Broker {
    fn default() -> Self {
        Self::new(Connectors::new(Arc::new(OidcConnector::new(
            Arc::new(NoHttp),
            Arc::new(NoRemoteJwks),
        ))))
    }
}

/// The broker endpoint of `provider` under the realm's `issuer`, where providers send the
/// browser back to.
pub fn endpoint_url(issuer: &str, provider: &Alias) -> BrokerResult<Url> {
    broker_url(issuer, provider, path::ENDPOINT)
}

/// Where `provider` sends the browser back to after logging it out.
pub fn logout_response_url(issuer: &str, provider: &Alias) -> BrokerResult<Url> {
    broker_url(issuer, provider, path::LOGOUT_RESPONSE)
}

fn broker_url(issuer: &str, provider: &Alias, suffix: &str) -> BrokerResult<Url> {
    let url = [
        issuer.trim_end_matches(path::SEPARATOR),
        path::BROKER,
        path::SEPARATOR,
        provider.as_str(),
        suffix,
    ]
    .concat();
    Url::parse(&url).map_err(|err| BrokerError::internal(format!("invalid issuer URL: {err}")))
}

impl fmt::Debug for Broker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Broker")
            .field("connectors", &self.connectors)
            .field("mappers", &self.mappers)
            .finish()
    }
}

impl Broker {
    pub fn new(connectors: Connectors) -> Self {
        Self {
            connectors,
            mappers: IdpMappers::default(),
        }
    }

    #[must_use]
    pub fn with_mappers(self, mappers: IdpMappers) -> Self {
        Self { mappers, ..self }
    }

    /// The broker also running the identity provider mappers realms install.
    #[must_use]
    pub fn with_realm_mappers(self, realms: Arc<dyn RealmIdpMappers>) -> Self {
        Self {
            mappers: self.mappers.with_realms(realms),
            ..self
        }
    }

    pub(crate) fn connector(
        &self,
        provider: &IdentityProvider,
    ) -> BrokerResult<&dyn IdentityProviderConnector> {
        self.connectors.connector(provider).ok_or_else(|| {
            BrokerError::misconfigured(format!("no connector handles {}", provider.alias))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_endpoint_hangs_below_the_issuer() {
        assert_eq!(
            endpoint_url(
                "https://auth.example/t/acme/realms/main",
                &"corp".parse().unwrap()
            )
            .unwrap()
            .as_str(),
            "https://auth.example/t/acme/realms/main/broker/corp/endpoint"
        );
    }
}
