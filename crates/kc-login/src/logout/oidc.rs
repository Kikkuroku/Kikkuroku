use futures::{StreamExt, TryStreamExt, stream};
use kc_authn::Message;
use kc_core::Dispatch;
use kc_model::{EventId, EventKind, LoginEvent, UserSession, UserSessionId};
use kc_oidc::authorize::AuthorizationResponse;
use kc_oidc::endpoint::EndpointContext;
use kc_oidc::logout::{
    LoggedOut, LogoutDecision, LogoutRequest, PostLogoutRedirect, log_out_session,
};
use kc_oidc::{MapperRegistry, Params};

use crate::error::LoginResult;
use crate::identity::sso_session;
use crate::service::{Browser, LoginService, Navigation};
use crate::vocabulary::event_detail;

use super::{Logout, LogoutOutcome, confirmation, confirmed, endpoint, refused};

impl LoginService {
    /// Handles an RP-initiated logout request: ends the browser's session without asking when
    /// the request's `id_token_hint` names it and the browser navigated here, else asks the user
    /// first. `registry` completes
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
            LogoutDecision::LogOut(session) if browser.navigation == Navigation::TopLevel => {
                self.end(browser, &ctx, request, session).await
            }
            LogoutDecision::LogOut(session) | LogoutDecision::Confirm(session) => Ok(Logout {
                outcome: LogoutOutcome::Confirm {
                    confirmation: confirmation(&browser.issuer, browser.realm, session, params)?,
                },
                ui_locales: request.ui_locales,
                events: Vec::new(),
                binding: None,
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
        if let Some(asked) = confirmed.saml {
            return self
                .confirm_saml_log_out(browser, registry, confirmed.sid, &asked)
                .await;
        }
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
        let (upstream, binding) = self
            .upstream_logout(browser, &logged_out, next.as_ref())
            .await?
            .map_or((None, None), |upstream| {
                (Some(upstream.request), upstream.binding)
            });
        let then = upstream.or_else(|| next.map(AuthorizationResponse::Redirect));
        Ok(Logout::answered(logged_out, then, request.ui_locales, events).with_binding(binding))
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
