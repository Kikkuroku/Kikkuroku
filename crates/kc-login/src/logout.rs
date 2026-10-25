use chrono::{DateTime, TimeDelta};
use futures::{StreamExt, TryStreamExt, stream};
use kc_authn::Message;
use kc_core::Dispatch;
use kc_model::{
    EventId, EventKind, KeyAlgorithm, Locale, LoginEvent, Realm, StringMap, UserSession,
    UserSessionId,
};
use kc_oidc::endpoint::EndpointContext;
use kc_oidc::logout::{
    LoggedOut, LogoutDecision, LogoutRequest, PostLogoutRedirect, log_out_session,
};
use kc_oidc::{
    Issuer, MapperRegistry, OAuthError, OAuthErrorKind, OAuthResult, Params, Reason, TokenClaims,
    sign, verify,
};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::LoginResult;
use crate::identity::sso_session;
use crate::service::{Browser, LoginService};
use crate::vocabulary::{LOGOUT_CONFIRMATION_TOKEN_TYPE, event_detail};

/// The logout confirmation form's token: the request's parameters and the session it ends,
/// signed with the realm's HS512 key and valid as long as a login may take.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogoutConfirmation {
    pub iss: String,
    pub exp: i64,
    pub sid: UserSessionId,
    pub params: StringMap,
}

impl TokenClaims for LogoutConfirmation {
    const TYPE: &'static str = LOGOUT_CONFIRMATION_TOKEN_TYPE;
}

/// What the browser is shown after a logout request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogoutOutcome {
    /// Ask the user before ending the browser's session; the form posts `confirmation` back.
    Confirm { confirmation: String },
    /// The session ended, or there was none: clear the identity cookie, tell the front-channel
    /// clients, then go to `redirect` (back to the client, or on to the identity provider the
    /// session came from) or say the user is logged out.
    LoggedOut {
        logged_out: LoggedOut,
        redirect: Option<Url>,
    },
    /// The request cannot go on.
    Error(Message),
}

#[derive(Debug)]
pub struct Logout {
    pub outcome: LogoutOutcome,
    /// The request's `ui_locales`, preferred for the page's language.
    pub ui_locales: Vec<Locale>,
    /// Events stored with the logout; send them after the transaction committed.
    pub events: Vec<Dispatch>,
}

impl Logout {
    pub fn error(message: Message) -> Self {
        Self {
            outcome: LogoutOutcome::Error(message),
            ui_locales: Vec::new(),
            events: Vec::new(),
        }
    }

    fn ended(logged_out: LoggedOut, request: LogoutRequest, events: Vec<Dispatch>) -> Self {
        let redirect = request.redirect.as_ref().map(PostLogoutRedirect::location);
        Self::going_on(logged_out, redirect, request.ui_locales, events)
    }

    pub(crate) fn going_on(
        logged_out: LoggedOut,
        redirect: Option<Url>,
        ui_locales: Vec<Locale>,
        events: Vec<Dispatch>,
    ) -> Self {
        Self {
            outcome: LogoutOutcome::LoggedOut {
                logged_out,
                redirect,
            },
            ui_locales,
            events,
        }
    }
}

impl LoginService {
    /// Handles an RP-initiated logout request: ends the browser's session without asking when
    /// the request's `id_token_hint` names it, else asks the user first. `registry` completes
    /// the endpoint context; logout maps no claims.
    pub async fn log_out(
        &self,
        browser: Browser<'_>,
        registry: &MapperRegistry,
        params: &Params,
    ) -> LoginResult<Logout> {
        let ctx = endpoint(browser, registry);
        let request = match LogoutRequest::validate(&ctx, params).await {
            Ok(request) => request,
            Err(err) => return refused(err),
        };
        let sso = sso_session(
            browser.tx,
            browser.realm,
            browser.issuer.now,
            browser.identity,
        )
        .await?;
        match request.decide(sso.map(|(session, _)| session.id)) {
            LogoutDecision::LogOut(session) => self.end(browser, &ctx, request, session).await,
            LogoutDecision::Confirm(session) => Ok(Logout {
                outcome: LogoutOutcome::Confirm {
                    confirmation: confirmation(&browser.issuer, browser.realm, session, params)?,
                },
                ui_locales: request.ui_locales,
                events: Vec::new(),
            }),
            LogoutDecision::NoSession => {
                Ok(Logout::ended(LoggedOut::default(), request, Vec::new()))
            }
        }
    }

    /// Ends the session a confirmation form names when the browser is still signed in with
    /// it; a browser signed in with another session gets an error, one signed out is done.
    pub async fn confirm_log_out(
        &self,
        browser: Browser<'_>,
        registry: &MapperRegistry,
        confirmation: &str,
    ) -> LoginResult<Logout> {
        let Some(confirmed) = confirmed(&browser.issuer, confirmation) else {
            return Ok(Logout::error(Message::InvalidRequest));
        };
        let ctx = endpoint(browser, registry);
        let request = match LogoutRequest::validate(&ctx, &Params::from(confirmed.params)).await {
            Ok(request) => request,
            Err(err) => return refused(err),
        };
        let sso = sso_session(
            browser.tx,
            browser.realm,
            browser.issuer.now,
            browser.identity,
        )
        .await?;
        match sso.map(|(session, _)| session.id) {
            Some(session) if session == confirmed.sid => {
                self.end(browser, &ctx, request, session).await
            }
            Some(_) => Ok(Logout::error(Message::InvalidRequest)),
            None => Ok(Logout::ended(LoggedOut::default(), request, Vec::new())),
        }
    }

    async fn end(
        &self,
        browser: Browser<'_>,
        ctx: &EndpointContext<'_>,
        request: LogoutRequest,
        session: UserSessionId,
    ) -> LoginResult<Logout> {
        let logged_out = log_out_session(ctx, session).await?;
        let events = stream::iter(&logged_out.sessions)
            .then(|session| self.logout_event(browser, &request, session))
            .try_collect()
            .await?;
        let next = request.redirect.as_ref().map(PostLogoutRedirect::location);
        let redirect = match self
            .upstream_logout_url(browser, &logged_out, next.as_ref())
            .await?
        {
            Some(upstream) => Some(upstream),
            None => next,
        };
        Ok(Logout::going_on(
            logged_out,
            redirect,
            request.ui_locales,
            events,
        ))
    }

    /// Stores the logout event of `session` within the request's transaction.
    async fn logout_event(
        &self,
        browser: Browser<'_>,
        request: &LogoutRequest,
        session: &UserSession,
    ) -> LoginResult<Dispatch> {
        let event = LoginEvent::new(
            EventId::generate(),
            browser.realm.context(),
            EventKind::Logout,
            browser.issuer.now,
        )
        .for_user(session.user_id)
        .in_session(session.id);
        let event = request.client.iter().fold(event, |event, client| {
            event.for_client(client.client_id.clone())
        });
        let event = browser
            .ip_address
            .into_iter()
            .fold(event, LoginEvent::from_ip);
        let event = request.redirect.iter().fold(event, |event, redirect| {
            event.with_detail(event_detail::REDIRECT_URI, redirect.uri.as_str())
        });
        Ok(self
            .publisher()
            .record_login(browser.tx, browser.realm, event)
            .await?)
    }
}

pub(crate) fn endpoint<'a>(
    browser: Browser<'a>,
    registry: &'a MapperRegistry,
) -> EndpointContext<'a> {
    EndpointContext {
        tx: browser.tx,
        realm: browser.realm,
        issuer: browser.issuer,
        registry,
    }
}

/// An invalid request is shown as such; failures of the server are its own.
fn refused(err: OAuthError) -> LoginResult<Logout> {
    match err.kind() {
        OAuthErrorKind::ServerError | OAuthErrorKind::TemporarilyUnavailable => Err(err.into()),
        _ => {
            tracing::debug!(error = %err, "logout request refused");
            Ok(Logout::error(Message::InvalidRequest))
        }
    }
}

/// The confirmation form's token for ending `session` as `params` ask.
fn confirmation(
    issuer: &Issuer<'_>,
    realm: &Realm,
    session: UserSessionId,
    params: &Params,
) -> OAuthResult<String> {
    let key = issuer
        .keys
        .signer(KeyAlgorithm::Hs512)
        .ok_or(Reason::NoSigningKey)?;
    let expires_at = TimeDelta::from_std(realm.tokens.login_timeout)
        .ok()
        .and_then(|lifespan| issuer.now.checked_add_signed(lifespan))
        .unwrap_or(issuer.now);
    sign(
        &LogoutConfirmation {
            iss: issuer.url.to_owned(),
            exp: expires_at.timestamp(),
            sid: session,
            params: params.to_map(),
        },
        key,
    )
}

/// The confirmation `token` carries, if this issuer signed it and it has not expired.
fn confirmed(issuer: &Issuer<'_>, token: &str) -> Option<LogoutConfirmation> {
    verify::<LogoutConfirmation>(token, issuer.keys)
        .ok()
        .filter(|confirmation| {
            confirmation.iss == issuer.url
                && DateTime::from_timestamp(confirmation.exp, 0).is_some_and(|exp| exp > issuer.now)
        })
}
