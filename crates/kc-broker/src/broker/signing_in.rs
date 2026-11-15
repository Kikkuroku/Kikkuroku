use kc_crypto::{random_token, s256_challenge};
use kc_model::{AuthenticationSession, IdentityProvider, User};
use kc_oidc::Params;

use crate::accounts;
use crate::connector::{LoginCallback, LoginStart};
use crate::error::{BrokerError, BrokerResult};
use crate::first_login::FirstLogin;
use crate::identity::BrokeredIdentity;
use crate::login::{LoginState, PendingLogin, with_pending_login};
use crate::mapper::{MappedUser, MapperPhase};
use crate::vocabulary::{CODE_VERIFIER_BYTES, NONCE_BYTES, STATE_BYTES};

use super::{Arrival, Broker, BrokerContext, Refusal, Started, endpoint_url};

impl Broker {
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
}
