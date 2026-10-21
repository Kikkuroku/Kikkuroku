use std::fmt;
use std::sync::Arc;

use kc_crypto::{random_token, s256_challenge};
use kc_model::{
    Alias, AuthenticationSession, IdentityProvider, IdentityProviderMapper, Realm, SyncMode, User,
    UserId,
};
use kc_oidc::client_auth::NoRemoteJwks;
use kc_oidc::{Issuer, Params};
use kc_storage::TenantTransaction;
use url::Url;

use crate::accounts;
use crate::connector::{
    Connectors, IdentityProviderConnector, LoginCallback, LoginStart, OidcConnector,
};
use crate::error::{BrokerError, BrokerResult};
use crate::first_login::{Decision, Refusal, decide, new_user, updated_user, username};
use crate::http::NoHttp;
use crate::identity::BrokeredIdentity;
use crate::login::{LoginState, PendingLogin, with_pending_login};
use crate::mapper::{IdpMappers, MappedUser, MapperPhase};
use crate::vocabulary::{CODE_VERIFIER_BYTES, NONCE_BYTES, STATE_BYTES, path};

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
    /// Where the browser signs in at the provider.
    pub location: Url,
}

/// How a brokered login ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Arrival {
    /// Signed in as this user, whose account is linked to the identity.
    SignedIn(User),
    /// This user has to sign in before the identity is linked to their account; then
    /// [`Broker::link`] it.
    Reauthenticate(User),
    Refused(Refusal),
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

    fn connector(
        &self,
        provider: &IdentityProvider,
    ) -> BrokerResult<&dyn IdentityProviderConnector> {
        self.connectors.connector(provider).ok_or_else(|| {
            BrokerError::misconfigured(format!("no connector handles {}", provider.alias))
        })
    }

    /// Sends the browser to `provider` with a fresh `state`, `nonce` and PKCE verifier, which
    /// the returned session keeps.
    pub async fn start(
        &self,
        ctx: BrokerContext<'_>,
        session: AuthenticationSession,
        provider: &IdentityProvider,
    ) -> BrokerResult<Started> {
        let connector = self.connector(provider)?;
        let state = LoginState::new(session.id, random_token(STATE_BYTES)?);
        let nonce = random_token(NONCE_BYTES)?;
        let verifier = random_token(CODE_VERIFIER_BYTES)?;
        let redirect_uri = endpoint_url(ctx.issuer.url, &provider.alias)?;
        let location = connector
            .authorization_url(&LoginStart {
                provider,
                redirect_uri: &redirect_uri,
                state: &state.value(),
                nonce: nonce.expose(),
                code_challenge: &s256_challenge(verifier.expose()),
                login_hint: session.request.login_hint.as_deref(),
            })
            .await?;
        let login = PendingLogin::new(provider.alias.clone(), state.secret(), nonce, verifier);
        Ok(Started {
            session: with_pending_login(session, &login)?,
            location,
        })
    }

    /// The identity `provider` vouches for in its answer to `login`.
    pub async fn identity(
        &self,
        ctx: BrokerContext<'_>,
        provider: &IdentityProvider,
        login: &PendingLogin,
        params: &Params,
    ) -> BrokerResult<BrokeredIdentity> {
        if *login.provider() != provider.alias {
            return Err(BrokerError::invalid_state(
                "the login was sent to another provider",
            ));
        }
        let redirect_uri = endpoint_url(ctx.issuer.url, &provider.alias)?;
        self.connector(provider)?
            .identity(&LoginCallback {
                provider,
                redirect_uri: &redirect_uri,
                params,
                nonce: login.nonce().expose(),
                code_verifier: login.code_verifier(),
                realm: ctx.issuer,
            })
            .await
    }

    /// Finds, links or creates the account of `identity` (first broker login) and keeps linked
    /// accounts in sync.
    pub async fn sign_in(
        &self,
        ctx: BrokerContext<'_>,
        provider: &IdentityProvider,
        identity: &BrokeredIdentity,
    ) -> BrokerResult<Arrival> {
        let mappers = self.mappers_of(ctx, provider).await?;
        let imported = self.mappers.map(
            provider,
            &mappers,
            MapperPhase::Import,
            MappedUser::from_identity(identity, provider.trust_email),
            identity,
        );
        let username = username(&imported, identity);
        let candidates =
            accounts::candidates(ctx.tx, ctx.realm, identity, &imported, username.as_ref()).await?;
        let new_user = username.map(|username| {
            new_user(
                UserId::generate(),
                ctx.realm.context(),
                username,
                &imported,
                ctx.issuer.now,
            )
        });
        match decide(candidates, &imported, new_user) {
            Decision::SignIn(user) => {
                accounts::refresh_link(ctx.tx, ctx.realm, identity, &user).await?;
                self.synchronize(ctx, provider, &mappers, identity, user)
                    .await
                    .map(Arrival::SignedIn)
            }
            Decision::Create(user) => {
                accounts::create(ctx.tx, ctx.realm, identity, user, &imported)
                    .await
                    .map(Arrival::SignedIn)
            }
            Decision::Link(user) => self
                .link(ctx, provider, identity, user)
                .await
                .map(Arrival::SignedIn),
            Decision::Reauthenticate(user) => Ok(Arrival::Reauthenticate(user)),
            Decision::Refused(refusal) => Ok(Arrival::Refused(refusal)),
        }
    }

    /// Links `identity` to the account of `user`, who signed in to confirm it.
    pub async fn link(
        &self,
        ctx: BrokerContext<'_>,
        provider: &IdentityProvider,
        identity: &BrokeredIdentity,
        user: User,
    ) -> BrokerResult<User> {
        accounts::link(ctx.tx, ctx.realm, identity, &user).await?;
        let mappers = self.mappers_of(ctx, provider).await?;
        self.synchronize(ctx, provider, &mappers, identity, user)
            .await
    }

    async fn mappers_of(
        &self,
        ctx: BrokerContext<'_>,
        provider: &IdentityProvider,
    ) -> BrokerResult<Vec<IdentityProviderMapper>> {
        Ok(ctx
            .tx
            .identity_provider_mappers()
            .list_for_provider(ctx.realm.context(), &provider.alias)
            .await?)
    }

    /// Applies the synchronizing mappers, and the identity's profile when the provider
    /// forces it.
    async fn synchronize(
        &self,
        ctx: BrokerContext<'_>,
        provider: &IdentityProvider,
        mappers: &[IdentityProviderMapper],
        identity: &BrokeredIdentity,
        user: User,
    ) -> BrokerResult<User> {
        let base = match provider.sync_mode {
            SyncMode::Force => MappedUser::from_identity(identity, provider.trust_email),
            SyncMode::Import => MappedUser::from_user(&user),
        };
        let mapped = self
            .mappers
            .map(provider, mappers, MapperPhase::Update, base, identity);
        let updated = updated_user(user.clone(), &mapped);
        accounts::update(ctx.tx, ctx.realm, user, updated, &mapped).await
    }
}

/// The broker endpoint of `provider` under the realm's `issuer`, where providers send the
/// browser back to.
pub fn endpoint_url(issuer: &str, provider: &Alias) -> BrokerResult<Url> {
    let url = [
        issuer.trim_end_matches(path::SEPARATOR),
        path::BROKER,
        path::SEPARATOR,
        provider.as_str(),
        path::ENDPOINT,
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
