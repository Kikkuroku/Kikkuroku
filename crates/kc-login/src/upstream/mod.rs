//! Logging out at the identity providers sessions came from, and logouts they send.

mod backchannel;
mod saml_provider;

use chrono::{DateTime, TimeDelta};
use kc_authn::Message;
use kc_broker::BrokerContext;
use kc_core::Dispatch;
use kc_crypto::{random_token, verify_secret};
use kc_model::{
    Alias, EventId, EventKind, IdentityProvider, KeyAlgorithm, LoginEvent, RealmContext, Secret,
    SecretHash, SingleUseEntry, UserSession,
};
use kc_oidc::authorize::AuthorizationResponse;
use kc_oidc::endpoint::EndpointContext;
use kc_oidc::logout::LoggedOut;
use kc_oidc::vocabulary::param;
use kc_oidc::{Issuer, OAuthError, Params, Reason, TokenClaims, sign, single_use, verify};
use kc_saml::vocabulary::parameter;
use kc_storage::TenantTransaction;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::LoginResult;
use crate::logout::Logout;
use crate::service::{Browser, LoginService};
use crate::vocabulary::{
    BROKER_LOGOUT_ID_BYTES, BROKER_LOGOUT_SINGLE_USE, BROKER_LOGOUT_STATE_TYPE,
};

/// The `state` of a logout at an identity provider: the provider and where the browser goes
/// once it is back, signed with the realm's HS512 key and valid as long as a login may take.
/// It works once (`jti`) and only in the browser that started the logout (`bnd`, the hash of
/// its binding secret).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerLogoutState {
    pub iss: String,
    pub exp: i64,
    pub jti: String,
    pub bnd: SecretHash,
    pub idp: Alias,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<Url>,
}

impl TokenClaims for BrokerLogoutState {
    const TYPE: &'static str = BROKER_LOGOUT_STATE_TYPE;
}

/// How a back-channel logout request from an identity provider ended.
#[derive(Debug)]
pub enum BackchannelLogout {
    /// The sessions it names ended; their clients are to be told once the transaction
    /// committed, and the events sent.
    Done {
        logged_out: LoggedOut,
        events: Vec<Dispatch>,
    },
    /// The request is not one the provider sent.
    Refused,
}

/// The enabled provider called `alias`.
pub(super) async fn enabled_provider(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    alias: &Alias,
) -> LoginResult<Option<IdentityProvider>> {
    Ok(tx
        .identity_providers()
        .get_by_alias(realm, alias)
        .await?
        .filter(|provider| provider.enabled))
}

/// How a logout goes on at the identity provider its session came from.
pub(crate) struct UpstreamLogout {
    pub(crate) request: AuthorizationResponse,
    /// The browser's new binding secret, when it had none.
    pub(crate) binding: Option<Secret>,
}

/// The logout `state` for `provider`, going on to `next` in the browser whose binding secret
/// hashes to `binding`.
fn state(
    issuer: &Issuer<'_>,
    browser: Browser<'_>,
    provider: &Alias,
    next: Option<&Url>,
    binding: SecretHash,
) -> LoginResult<String> {
    let key = issuer
        .keys
        .signer(KeyAlgorithm::Hs512)
        .ok_or(Reason::NoSigningKey)
        .map_err(OAuthError::from)?;
    let jti = random_token(BROKER_LOGOUT_ID_BYTES)?.expose().to_owned();
    let expires_at = TimeDelta::from_std(browser.realm.tokens.login_timeout)
        .ok()
        .and_then(|lifespan| issuer.now.checked_add_signed(lifespan))
        .unwrap_or(issuer.now);
    Ok(sign(
        &BrokerLogoutState {
            iss: issuer.url.to_owned(),
            exp: expires_at.timestamp(),
            jti,
            bnd: binding,
            idp: provider.clone(),
            next: next.cloned(),
        },
        key,
    )?)
}

/// Marks `state` used in the store every instance shares; `false` when it was used before.
async fn use_up(browser: Browser<'_>, state: &BrokerLogoutState) -> LoginResult<bool> {
    let Some(expires_at) = DateTime::from_timestamp(state.exp, 0) else {
        return Ok(false);
    };
    let key = single_use::key(BROKER_LOGOUT_SINGLE_USE, &[&state.jti]);
    Ok(browser
        .tx
        .single_use()
        .put_if_absent(
            SingleUseEntry::new(browser.realm.context(), key, expires_at),
            browser.issuer.now,
        )
        .await?)
}

impl LoginService {
    /// How the browser logs out at the provider the ended session came from before it goes
    /// on to `next`; `None` when the provider is not to be told, or cannot be reached.
    pub(crate) async fn upstream_logout(
        &self,
        browser: Browser<'_>,
        logged_out: &LoggedOut,
        next: Option<&Url>,
    ) -> LoginResult<Option<UpstreamLogout>> {
        let Some((session, broker)) = logged_out
            .sessions
            .iter()
            .find_map(|session| Some((session, session.broker.as_ref()?)))
        else {
            return Ok(None);
        };
        let Some(provider) = enabled_provider(
            browser.tx,
            browser.realm.context(),
            &broker.identity_provider,
        )
        .await?
        else {
            return Ok(None);
        };
        let (bound_to, binding) = browser.binding_hash()?;
        let state = state(&browser.issuer, browser, &provider.alias, next, bound_to)?;
        let context = BrokerContext {
            tx: browser.tx,
            realm: browser.realm,
            issuer: browser.issuer,
        };
        match self
            .broker
            .logout_request(context, &provider, session, &state)
            .await
        {
            Ok(request) => Ok(request.map(|request| UpstreamLogout { request, binding })),
            Err(err) if err.is_infrastructure() => Err(err.into()),
            Err(err) => {
                tracing::warn!(kind = ?err.kind(), error = %err, "logging out at the provider failed");
                Ok(None)
            }
        }
    }

    /// Goes on with a logout the provider `alias` sends the browser back from
    /// (`…/broker/{alias}/logout-response`, or a SAML `LogoutResponse` to the broker endpoint):
    /// to where the logout's `state`, or `RelayState`, says. A state works once, on whichever
    /// instance it comes back to, and only in the browser that started the logout; any other
    /// is answered with an error and goes nowhere. The browser's identity is left alone: the
    /// logout that issued the state settled it.
    pub async fn broker_logged_out(
        &self,
        browser: Browser<'_>,
        alias: &Alias,
        params: &Params,
    ) -> LoginResult<Logout> {
        let returned = params
            .get(param::STATE)
            .or_else(|| params.get(parameter::RELAY_STATE))
            .and_then(|state| verify::<BrokerLogoutState>(state, browser.issuer.keys).ok())
            .filter(|state| {
                state.iss == browser.issuer.url
                    && state.idp == *alias
                    && DateTime::from_timestamp(state.exp, 0)
                        .is_some_and(|exp| exp > browser.issuer.now)
            })
            .filter(|state| {
                browser
                    .binding
                    .is_some_and(|secret| verify_secret(&state.bnd, secret.expose()))
            });
        match returned {
            Some(state) if use_up(browser, &state).await? => {
                Ok(
                    Logout::going_on(LoggedOut::default(), state.next, Vec::new(), Vec::new())
                        .keeping_identity(),
                )
            }
            _ => Ok(Logout::error(Message::InvalidRequest)),
        }
    }

    pub(super) async fn upstream_logout_event(
        &self,
        ctx: &EndpointContext<'_>,
        session: &UserSession,
    ) -> LoginResult<Dispatch> {
        let event = LoginEvent::new(
            EventId::generate(),
            ctx.realm.context(),
            EventKind::Logout,
            ctx.issuer.now,
        )
        .for_user(session.user_id)
        .in_session(session.id);
        Ok(self
            .publisher()
            .record_login(ctx.tx, ctx.realm, event)
            .await?)
    }
}
