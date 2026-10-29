//! Logging out at the identity providers sessions came from, and logouts they send.

use std::collections::BTreeSet;

use chrono::{DateTime, TimeDelta};
use futures::{StreamExt, TryStreamExt, stream};
use kc_authn::Message;
use kc_broker::{BrokerContext, SamlConnector};
use kc_core::Dispatch;
use kc_crypto::random_token;
use kc_model::{
    Alias, EventId, EventKind, IdentityProvider, KeyAlgorithm, LoginEvent, RealmContext,
    UserSession, UserSessionId,
};
use kc_oidc::authorize::AuthorizationResponse;
use kc_oidc::endpoint::EndpointContext;
use kc_oidc::logout::{LoggedOut, log_out_session};
use kc_oidc::vocabulary::param;
use kc_oidc::{Issuer, MapperRegistry, OAuthResult, Params, Reason, TokenClaims, sign, verify};
use kc_saml::vocabulary::parameter;
use kc_saml::{AssertedName, LogoutRequest, Received};
use kc_storage::{BrokerMatch, BrokerSessions, Page, SessionQuery, TenantTransaction};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::LoginResult;
use crate::identity::sso_session;
use crate::logout::{self, Logout};
use crate::saml::RANDOM_BYTES;
use crate::service::{Browser, LoginService};
use crate::vocabulary::BROKER_LOGOUT_STATE_TYPE;

/// The `state` of a logout at an identity provider: the provider and where the browser goes
/// once it is back, signed with the realm's HS512 key and valid as long as a login may take.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerLogoutState {
    pub iss: String,
    pub exp: i64,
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

impl LoginService {
    /// How the browser logs out at the provider the ended session came from before it goes
    /// on to `next`; `None` when the provider is not to be told, or cannot be reached.
    pub(crate) async fn upstream_logout(
        &self,
        browser: Browser<'_>,
        logged_out: &LoggedOut,
        next: Option<&Url>,
    ) -> LoginResult<Option<AuthorizationResponse>> {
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
        let state = state(&browser.issuer, browser, &provider.alias, next)?;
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
            Ok(request) => Ok(request),
            Err(err) if err.is_infrastructure() => Err(err.into()),
            Err(err) => {
                tracing::warn!(kind = ?err.kind(), error = %err, "logging out at the provider failed");
                Ok(None)
            }
        }
    }

    /// Goes on with a logout the provider `alias` sends the browser back from
    /// (`…/broker/{alias}/logout-response`, or a SAML `LogoutResponse` to the broker endpoint):
    /// to where the logout's `state`, or `RelayState`, says.
    pub fn broker_logged_out(
        &self,
        browser: Browser<'_>,
        alias: &Alias,
        params: &Params,
    ) -> Logout {
        let returned = params
            .get(param::STATE)
            .or_else(|| params.get(parameter::RELAY_STATE))
            .and_then(|state| verify::<BrokerLogoutState>(state, browser.issuer.keys).ok())
            .filter(|state| {
                state.iss == browser.issuer.url
                    && state.idp == *alias
                    && DateTime::from_timestamp(state.exp, 0)
                        .is_some_and(|exp| exp > browser.issuer.now)
            });
        match returned {
            Some(state) => {
                Logout::going_on(LoggedOut::default(), state.next, Vec::new(), Vec::new())
            }
            None => Logout::error(Message::InvalidRequest),
        }
    }

    /// Ends the sessions the back-channel logout request `token` of the provider `alias`
    /// names (OpenID Connect Back-Channel Logout 1.0): the provider session it names, else
    /// every session of the provider's user.
    pub async fn backchannel_logout(
        &self,
        ctx: &EndpointContext<'_>,
        alias: &Alias,
        token: &str,
    ) -> LoginResult<BackchannelLogout> {
        let Some(provider) = enabled_provider(ctx.tx, ctx.realm.context(), alias).await? else {
            return Ok(BackchannelLogout::Refused);
        };
        let context = BrokerContext {
            tx: ctx.tx,
            realm: ctx.realm,
            issuer: ctx.issuer,
        };
        let broker = match self.broker.logged_out(context, &provider, token).await {
            Ok(broker) => broker,
            Err(err) if err.is_infrastructure() => return Err(err.into()),
            Err(err) => {
                tracing::debug!(kind = ?err.kind(), error = %err, "back-channel logout refused");
                return Ok(BackchannelLogout::Refused);
            }
        };
        let query = SessionQuery {
            broker: Some(broker),
            ..SessionQuery::default()
        };
        let sessions = ctx
            .tx
            .user_sessions()
            .list(ctx.realm.context(), &query, Page::ALL, ctx.issuer.now)
            .await?;
        let logged_out = stream::iter(sessions)
            .then(|session| log_out_session(ctx, session.id))
            .try_fold(LoggedOut::default(), |all, one| async move {
                Ok(LoggedOut {
                    sessions: all.sessions.into_iter().chain(one.sessions).collect(),
                    backchannel: all.backchannel.into_iter().chain(one.backchannel).collect(),
                    frontchannel: Vec::new(),
                    saml: Vec::new(),
                })
            })
            .await?;
        let events = stream::iter(&logged_out.sessions)
            .then(|session| self.upstream_logout_event(ctx, session))
            .try_collect()
            .await?;
        Ok(BackchannelLogout::Done { logged_out, events })
    }

    /// Ends the sessions the logout request `received` of the SAML provider `alias` at its
    /// broker `endpoint` names: those of its `SessionIndex`es, else the browser's and those of
    /// the user its `NameID` names, of the provider and noted with that `NameID`. Their other
    /// clients are told as in any logout; the provider is answered at its logout service.
    pub async fn saml_provider_logout(
        &self,
        browser: Browser<'_>,
        registry: &MapperRegistry,
        alias: &Alias,
        received: &Received,
        endpoint: &str,
    ) -> LoginResult<Logout> {
        let Some(provider) = enabled_provider(browser.tx, browser.realm.context(), alias).await?
        else {
            return Ok(Logout::error(Message::InvalidRequest));
        };
        let request = match SamlConnector::logout_requested(
            &provider,
            received,
            endpoint,
            browser.issuer.now,
        ) {
            Ok(request) => request,
            Err(err) if err.is_infrastructure() => return Err(err.into()),
            Err(err) => {
                tracing::debug!(kind = ?err.kind(), error = %err, "SAML provider logout refused");
                return Ok(Logout::error(Message::InvalidRequest));
            }
        };
        let ctx = logout::endpoint(browser, registry);
        let ctx = &ctx;
        let sessions = provider_sessions(browser, alias, &request).await?;
        let logged_out = stream::iter(sessions)
            .then(|session| log_out_session(ctx, session))
            .try_fold(
                LoggedOut::default(),
                |all, one| async move { Ok(all.and(one)) },
            )
            .await?;
        let events = stream::iter(&logged_out.sessions)
            .then(|session| self.upstream_logout_event(ctx, session))
            .try_collect()
            .await?;
        let nonce = random_token(RANDOM_BYTES)?;
        let then = match SamlConnector::logout_answer(
            &provider,
            &request,
            &browser.issuer,
            browser.realm.tokens.signature_algorithm,
            nonce.expose(),
            received.relay_state(),
        ) {
            Ok(then) => then,
            Err(err) if err.is_infrastructure() => return Err(err.into()),
            Err(err) => {
                tracing::warn!(kind = ?err.kind(), error = %err, "SAML logout response not built");
                None
            }
        };
        Ok(Logout::answered(logged_out, then, Vec::new(), events))
    }

    async fn upstream_logout_event(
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

/// The sessions of the provider `alias` its logout `request` names, noted with its `NameID`.
async fn provider_sessions(
    browser: Browser<'_>,
    alias: &Alias,
    request: &LogoutRequest,
) -> LoginResult<Vec<UserSessionId>> {
    let named_by: Vec<BrokerMatch> = if request.session_indexes.is_empty() {
        vec![BrokerMatch::Subject(request.name_id.clone())]
    } else {
        request
            .session_indexes
            .iter()
            .cloned()
            .map(BrokerMatch::Session)
            .collect()
    };
    let realm = browser.realm.context();
    let found = stream::iter(named_by)
        .then(|of| async move {
            let query = SessionQuery {
                broker: Some(BrokerSessions {
                    provider: alias.clone(),
                    of,
                }),
                ..SessionQuery::default()
            };
            browser
                .tx
                .user_sessions()
                .list(realm, &query, Page::ALL, browser.issuer.now)
                .await
        })
        .try_collect::<Vec<_>>()
        .await?;
    let browsers = if request.session_indexes.is_empty() {
        sso_session(
            browser.tx,
            browser.realm,
            browser.issuer.now,
            browser.identity,
        )
        .await?
        .map(|(session, _)| session)
    } else {
        None
    };
    let named: BTreeSet<UserSessionId> = found
        .into_iter()
        .flatten()
        .chain(browsers)
        .filter(|session| {
            session
                .broker
                .as_ref()
                .is_some_and(|broker| broker.identity_provider == *alias)
                && AssertedName::from_notes(&session.notes)
                    .is_some_and(|name| name.value == request.name_id)
        })
        .map(|session| session.id)
        .collect();
    Ok(named.into_iter().collect())
}

/// The enabled provider called `alias`.
async fn enabled_provider(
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

/// The logout `state` for `provider`, going on to `next`.
fn state(
    issuer: &Issuer<'_>,
    browser: Browser<'_>,
    provider: &Alias,
    next: Option<&Url>,
) -> OAuthResult<String> {
    let key = issuer
        .keys
        .signer(KeyAlgorithm::Hs512)
        .ok_or(Reason::NoSigningKey)?;
    let expires_at = TimeDelta::from_std(browser.realm.tokens.login_timeout)
        .ok()
        .and_then(|lifespan| issuer.now.checked_add_signed(lifespan))
        .unwrap_or(issuer.now);
    sign(
        &BrokerLogoutState {
            iss: issuer.url.to_owned(),
            exp: expires_at.timestamp(),
            idp: provider.clone(),
            next: next.cloned(),
        },
        key,
    )
}
