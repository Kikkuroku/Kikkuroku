use std::fmt;
use std::sync::Arc;

use kc_crypto::{random_token, s256_challenge};
use kc_model::{
    AdminRoleMapping, Alias, AuthenticationSession, IdentityProvider, IdentityProviderMapper,
    Realm, SingleUseEntry, StringMap, SyncMode, User, UserSession,
};
use kc_oidc::authorize::AuthorizationResponse;
use kc_oidc::client_auth::NoRemoteJwks;
use kc_oidc::single_use;
use kc_oidc::vocabulary::single_use::LOGOUT_TOKEN;
use kc_oidc::{Issuer, Params};
use kc_storage::BrokerSessions;
use kc_storage::TenantTransaction;
use url::Url;

use crate::accounts;
use crate::connector::{
    Connectors, IdentityProviderConnector, LoginCallback, LoginStart, LogoutNotice, LogoutStart,
    OidcConnector,
};
use crate::error::{BrokerError, BrokerResult};
use crate::first_login::FirstLogin;
use crate::http::NoHttp;
use crate::identity::BrokeredIdentity;
use crate::login::{LoginState, PendingLogin, with_pending_login};
use crate::mapper::{
    IdpMappers, MappedUser, MapperPhase, RealmIdpMappers, session_notes, without_admin_roles,
};
use crate::profile::updated_user;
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
        let to = connector
            .login_request(&LoginStart {
                provider,
                redirect_uri: &redirect_uri,
                state: &state.value(),
                nonce: nonce.expose(),
                code_challenge: &s256_challenge(verifier.expose()),
                login_hint: session.request.login_hint.as_deref(),
                prompt: &session.request.prompt,
                max_age: session.request.max_age,
                realm: ctx.issuer,
                algorithm: ctx.realm.tokens.signature_algorithm,
            })
            .await?;
        let login = PendingLogin::new(provider.alias.clone(), state.secret(), nonce, verifier);
        Ok(Started {
            session: with_pending_login(session, &login)?,
            to,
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

    /// Signs in the account linked to `identity`, kept in sync; without one, the first
    /// broker login starts with the profile the import mappers make of the identity.
    pub async fn sign_in(
        &self,
        ctx: BrokerContext<'_>,
        provider: &IdentityProvider,
        identity: &BrokeredIdentity,
    ) -> BrokerResult<Arrival> {
        let identity = &identity.clone().kept_by(provider);
        let mappers = self.mappers_of(ctx, provider).await?;
        match accounts::linked(ctx.tx, ctx.realm, identity).await? {
            Some(user) if !user.enabled => Ok(Arrival::Refused(Refusal::UserDisabled)),
            Some(user) => {
                accounts::refresh_link(ctx.tx, ctx.realm, identity, &user).await?;
                self.synchronize(ctx, provider, &mappers, identity, user)
                    .await
                    .map(|user| Arrival::SignedIn(Box::new(user)))
            }
            None => {
                let profile = self
                    .mapped(
                        ctx,
                        provider,
                        &mappers,
                        MapperPhase::Import,
                        MappedUser::from_identity(identity, provider.trust_email),
                        identity,
                    )
                    .await?;
                Ok(Arrival::FirstLogin(Box::new(FirstLogin::new(
                    identity.clone(),
                    profile,
                ))))
            }
        }
    }

    /// Ends the first broker login of `first` as `user`, whom its flow identified: an account
    /// the flow created is linked already; an existing one is linked now and kept in sync,
    /// unless it is disabled or either side is linked elsewhere meanwhile.
    pub async fn complete(
        &self,
        ctx: BrokerContext<'_>,
        provider: &IdentityProvider,
        first: &FirstLogin,
        user: User,
    ) -> BrokerResult<Result<User, Refusal>> {
        self.link_identity(ctx, provider, &first.identity, user)
            .await
    }

    /// Links `identity` to the account of `user` and keeps it in sync, unless it is disabled
    /// or either side is linked elsewhere; an identity linked to `user` already stays as it is.
    pub async fn link_identity(
        &self,
        ctx: BrokerContext<'_>,
        provider: &IdentityProvider,
        identity: &BrokeredIdentity,
        user: User,
    ) -> BrokerResult<Result<User, Refusal>> {
        let identity = &identity.clone().kept_by(provider);
        match accounts::linked(ctx.tx, ctx.realm, identity).await? {
            Some(linked) if linked.id == user.id => return Ok(Ok(user)),
            Some(_) => return Ok(Err(Refusal::AlreadyLinked)),
            None => {}
        }
        if !user.enabled {
            return Ok(Err(Refusal::UserDisabled));
        }
        if accounts::link_of(ctx.tx, ctx.realm, identity, &user)
            .await?
            .is_some()
        {
            return Ok(Err(Refusal::AlreadyLinked));
        }
        self.link(ctx, provider, identity, user).await.map(Ok)
    }

    /// Links `identity` to the account of `user` and keeps it in sync.
    async fn link(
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

    /// How the browser logs out at `provider`, the user `session` came from, before it comes
    /// back to the realm with `state`; `None` when the provider is not to be told.
    pub async fn logout_request(
        &self,
        ctx: BrokerContext<'_>,
        provider: &IdentityProvider,
        session: &UserSession,
        state: &str,
    ) -> BrokerResult<Option<AuthorizationResponse>> {
        let Some(broker) = &session.broker else {
            return Ok(None);
        };
        let redirect_uri = logout_response_url(ctx.issuer.url, &provider.alias)?;
        let nonce = random_token(NONCE_BYTES)?;
        self.connector(provider)?
            .logout_request(&LogoutStart {
                provider,
                session: broker,
                notes: &session.notes,
                redirect_uri: &redirect_uri,
                state,
                nonce: nonce.expose(),
                realm: ctx.issuer,
                algorithm: ctx.realm.tokens.signature_algorithm,
            })
            .await
    }

    /// The sessions the back-channel logout request `token` of `provider` ends. Each token is
    /// taken once.
    pub async fn logged_out(
        &self,
        ctx: BrokerContext<'_>,
        provider: &IdentityProvider,
        token: &str,
    ) -> BrokerResult<BrokerSessions> {
        let now = ctx.issuer.now;
        let logout = self
            .connector(provider)?
            .logged_out(&LogoutNotice {
                provider,
                token,
                now,
            })
            .await?;
        let once = SingleUseEntry::new(
            ctx.realm.context(),
            single_use::key(LOGOUT_TOKEN, &[&provider.id.to_string(), &logout.token_id]),
            logout.usable_until,
        );
        if !ctx.tx.single_use().put_if_absent(once, now).await? {
            return Err(BrokerError::invalid_request(
                "the logout token was used before".to_owned(),
            ));
        }
        Ok(BrokerSessions {
            provider: provider.alias.clone(),
            of: logout.of,
        })
    }

    /// The user session notes of `provider`'s mappers.
    pub async fn session_notes(
        &self,
        ctx: BrokerContext<'_>,
        provider: &IdentityProvider,
    ) -> BrokerResult<StringMap> {
        Ok(session_notes(&self.mappers_of(ctx, provider).await?))
    }

    /// What `provider`'s mappers make of `base` in `phase`, without the realm's admin roles
    /// unless the provider may grant them.
    async fn mapped(
        &self,
        ctx: BrokerContext<'_>,
        provider: &IdentityProvider,
        mappers: &[IdentityProviderMapper],
        phase: MapperPhase,
        base: MappedUser,
        identity: &BrokeredIdentity,
    ) -> BrokerResult<MappedUser> {
        let mapped = self
            .mappers
            .map(ctx.tx, provider, mappers, phase, base, identity)
            .await?;
        match provider.admin_roles {
            AdminRoleMapping::Allowed => Ok(mapped),
            AdminRoleMapping::Refused => {
                without_admin_roles(ctx.tx, ctx.realm.context(), mapped).await
            }
        }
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
            .mapped(ctx, provider, mappers, MapperPhase::Update, base, identity)
            .await?;
        let updated = updated_user(user.clone(), &mapped);
        accounts::update(ctx.tx, ctx.realm, &provider.alias, user, updated, &mapped).await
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
