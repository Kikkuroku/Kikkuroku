use kc_authn::AuthError;
use kc_authn::level::{Achievement, FlowLevels, SsoDecision};
use kc_model::{AuthenticationFlow, AuthenticationSession, Client, User, UserSession};
use kc_oidc::Reason;

use crate::consent;
use crate::error::{LoginError, LoginResult};
use crate::flows::LoginFlow;
use crate::vocabulary::event_error;

use super::LoginService;
use super::authenticated::falls_short;
use super::authorize::refusal_of;
use super::browser::Browser;
use super::login::Login;

impl LoginService {
    /// The realm flow `login_flow` runs for `client`.
    pub(super) async fn flow(
        &self,
        browser: Browser<'_>,
        client: &Client,
        login_flow: LoginFlow,
    ) -> LoginResult<AuthenticationFlow> {
        match login_flow.flow_id(browser.realm, client) {
            Some(id) => {
                browser
                    .tx
                    .authentication_flows()
                    .get(browser.realm.context(), id)
                    .await?
            }
            None => None,
        }
        .ok_or_else(|| LoginError::internal("the realm lacks the session's flow"))
    }

    /// The levels of authentication `flow` guards.
    pub(super) fn levels(&self, flow: &AuthenticationFlow) -> LoginResult<FlowLevels> {
        Ok(FlowLevels::of(flow, self.engine.registry()).map_err(AuthError::from)?)
    }

    /// Answers a request with `prompt=none` from the single sign-on session alone.
    pub(super) async fn silently(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: AuthenticationSession,
        sso: Option<(UserSession, User)>,
    ) -> LoginResult<Login> {
        let request = session.request.clone();
        let refuse = |reason: Reason| Login::shown(refusal_of(browser, client, &request, reason));
        let Some((sso, user)) = sso else {
            return Ok(refuse(Reason::LoginRequired));
        };
        let flow = self.flow(browser, client, LoginFlow::Browser).await?;
        let levels = self.levels(&flow)?;
        let now = browser.issuer.now;
        match SsoDecision::of(
            &session.request,
            session.requested_level,
            &sso,
            &levels,
            now,
        ) {
            SsoDecision::Reauthenticate => return Ok(refuse(Reason::LoginRequired)),
            SsoDecision::StepUp { .. } => {
                return Ok(refuse(Reason::UnmetAuthenticationRequirements));
            }
            SsoDecision::Reuse => {}
        }
        let session = AuthenticationSession {
            user_id: Some(user.id),
            ..session
        };
        if falls_short(
            &session,
            &Achievement::of(&levels, Some(&sso), &session, now),
        ) {
            return Ok(refuse(Reason::UnmetAuthenticationRequirements));
        }
        if !consent::missing(browser, client, &session, &user)
            .await?
            .scopes
            .is_empty()
        {
            return Ok(refuse(Reason::ConsentRequired));
        }
        self.finish(browser, client, &session, &user, Some(&sso))
            .await
    }

    /// Ends a login that cannot reach the essential level the client asked for.
    pub(super) async fn unmet(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: &AuthenticationSession,
    ) -> LoginResult<Login> {
        browser
            .tx
            .authentication_sessions()
            .delete(browser.realm.context(), session.id)
            .await?;
        let event = self
            .failed(
                browser,
                client,
                session.user_id,
                event_error::UNMET_AUTHENTICATION_REQUIREMENTS,
            )
            .await?;
        Ok(Login::shown(refusal_of(
            browser,
            client,
            &session.request,
            Reason::UnmetAuthenticationRequirements,
        ))
        .with_event(Some(event)))
    }
}
