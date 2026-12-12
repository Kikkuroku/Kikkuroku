use futures::{StreamExt, TryStreamExt, stream};
use kc_authn::Message;
use kc_core::Dispatch;
use kc_model::{
    Client, EventId, EventKind, LoginEvent, RequestSigning, SamlBinding, UserSession, UserSessionId,
};
use kc_oidc::MapperRegistry;
use kc_oidc::logout::{LoggedOut, log_out_session};
use kc_saml::{LogoutRequest, Received};

use crate::error::LoginResult;
use crate::identity::sso_session;
use crate::saml;
use crate::service::{Browser, LoginService, Navigation};

use super::{Logout, LogoutOutcome, SamlLogoutAsked, endpoint};

impl LoginService {
    /// Handles a SAML provider's logout request (SAML Profiles 4.4) to the realm's SAML
    /// `saml_endpoint`: ends the sessions it names in which the provider has a part under the
    /// name it gives, tells the other parts' clients, and answers the provider with a signed
    /// `LogoutResponse` at its logout endpoint, by the request's binding when it can. A
    /// request of a provider that need not sign asks the user first when it would end the
    /// browser's session, as nothing proves the provider sent it. A refused request gets an
    /// error page.
    pub async fn log_out_saml(
        &self,
        browser: Browser<'_>,
        registry: &MapperRegistry,
        received: &Received,
        saml_endpoint: &str,
    ) -> LoginResult<Logout> {
        if browser.navigation == Navigation::Embedded {
            return Ok(Logout::error(Message::InvalidRequest));
        }
        let Some((client, request)) =
            saml::logout_request(browser, received, saml_endpoint).await?
        else {
            return Ok(Logout::error(Message::InvalidRequest));
        };
        let sessions = saml::logout_sessions(browser, &client, &request).await?;
        let unproven = client
            .saml()
            .is_some_and(|settings| matches!(settings.requests, RequestSigning::Optional));
        if let Some(session) = sessions.first().copied().filter(|_| unproven) {
            let confirmation = SamlLogoutAsked::of(&request, received).confirmation(
                &browser.issuer,
                browser.realm,
                session,
            )?;
            return Ok(Logout {
                outcome: LogoutOutcome::Confirm { confirmation },
                ui_locales: Vec::new(),
                events: Vec::new(),
                binding: None,
            });
        }
        let answer = (received.binding(), received.relay_state());
        self.end_saml(browser, registry, &client, &request, answer, sessions)
            .await
    }

    /// Ends `sessions` for the logout `request` of the provider `client`, tells their other
    /// clients and answers the provider by `answer`'s binding with its relay state.
    pub(super) async fn end_saml(
        &self,
        browser: Browser<'_>,
        registry: &MapperRegistry,
        client: &Client,
        request: &LogoutRequest,
        answer: (SamlBinding, Option<&str>),
        sessions: Vec<UserSessionId>,
    ) -> LoginResult<Logout> {
        let ctx = endpoint(browser, registry);
        let ctx = &ctx;
        let browser_session = sso_session(
            browser.tx,
            browser.realm,
            browser.issuer.now,
            browser.identity,
        )
        .await?
        .map(|(session, _)| session.id);
        let logged_out = stream::iter(sessions)
            .then(|session| log_out_session(ctx, session))
            .try_fold(
                LoggedOut::default(),
                |all, one| async move { Ok(all.and(one)) },
            )
            .await?;
        let logged_out = LoggedOut {
            saml: logged_out
                .saml
                .into_iter()
                .filter(|participant| participant.client.id != client.id)
                .collect(),
            ..logged_out
        };
        let events = stream::iter(&logged_out.sessions)
            .then(|session| self.saml_logout_event(browser, client, session))
            .try_collect()
            .await?;
        let (binding, relay_state) = answer;
        let then = saml::logout_response(browser, client, request, binding, relay_state)?;
        let browser_ended = browser_session.is_none_or(|ended| {
            logged_out
                .sessions
                .iter()
                .any(|session| session.id == ended)
        });
        let logout = Logout::answered(logged_out, then, Vec::new(), events);
        Ok(if browser_ended {
            logout
        } else {
            logout.keeping_identity()
        })
    }

    /// Stores the logout event of `session`, which the SAML provider `client` ended.
    async fn saml_logout_event(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: &UserSession,
    ) -> LoginResult<Dispatch> {
        let event = LoginEvent::new(
            EventId::generate(),
            browser.realm.context(),
            EventKind::Logout,
            browser.issuer.now,
        )
        .for_user(session.user_id)
        .in_session(session.id)
        .for_client(client.client_id.clone());
        let event = browser
            .ip_address
            .into_iter()
            .fold(event, LoginEvent::from_ip);
        Ok(self
            .publisher()
            .record_login(browser.tx, browser.realm, event)
            .await?)
    }
}
