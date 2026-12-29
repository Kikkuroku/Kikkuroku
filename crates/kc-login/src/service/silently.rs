use kc_authn::level::SsoDecision;
use kc_authn::{FlowContext, FlowResult, Run};
use kc_core::requested_scopes;
use kc_model::{AuthenticationSession, Client, User, UserSession};
use kc_oidc::Reason;

use crate::error::LoginResult;
use crate::flows::LoginFlow;
use crate::question::{self, Asked, Asking};
use crate::vocabulary::event_error;

use super::LoginService;
use super::authorize::refusal_of;
use super::begin::login_request;
use super::browser::Browser;
use super::events::end_sessions;
use super::login::Login;

impl LoginService {
    /// Answers a request with `prompt=none` from the single sign-on session alone: the flow of
    /// the client, the required actions and the questions before the answer all have to pass
    /// without a page, else the client gets the error saying what is missing.
    pub(super) async fn silently(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: AuthenticationSession,
        sso: Option<(UserSession, User)>,
    ) -> LoginResult<Login> {
        let request = session.request.clone();
        let refuse = |reason: Reason| Login::shown(refusal_of(browser, client, &request, reason));
        let usable = self.usable_sso(browser, client, &session, sso).await?;
        let Some((sso, signed_in)) = usable else {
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
        let login_request = login_request(browser, Some(&sso))?;
        let scopes = requested_scopes(
            browser.tx,
            browser.realm.context(),
            client,
            session.request.scope(),
        )
        .await?;
        let ctx = self.flow_context(browser, client, &login_request, &scopes);
        let Run {
            session,
            result,
            events,
            ending,
            ..
        } = self.engine.run(ctx, &flow, session, None).await?;
        let recorded = self
            .record_events(browser, client, Some(signed_in.id), events)
            .await?;
        let ended = end_sessions(browser, ending).await?;
        let reason = match result {
            FlowResult::Authenticated(user) if user.id == signed_in.id => {
                self.unanswered(browser, ctx, session, &user, &sso).await?
            }
            FlowResult::Failed(_) => Err(Reason::AccessDenied),
            FlowResult::Authenticated(_) | FlowResult::Challenge(_) | FlowResult::Redirect(_) => {
                Err(Reason::InteractionRequired)
            }
        };
        Ok(match reason {
            Ok(login) => login,
            Err(reason) => refuse(reason),
        }
        .with_events(recorded)
        .with_logged_out(ended))
    }

    /// The answer to the silent request of `session` once its flow let `user` through, else
    /// why there is none: the level reached, required actions and the questions decide.
    async fn unanswered(
        &self,
        browser: Browser<'_>,
        ctx: FlowContext<'_>,
        session: AuthenticationSession,
        user: &User,
        sso: &UserSession,
    ) -> LoginResult<Result<Login, Reason>> {
        let client = ctx.client;
        let session = AuthenticationSession {
            user_id: Some(user.id),
            ..session
        };
        let standing = self.standing(browser, ctx, &session).await?;
        if session
            .requested_level
            .is_some_and(|requested| requested.unmet_by(standing.reached))
        {
            return Ok(Err(Reason::UnmetAuthenticationRequirements));
        }
        if self.actions.due(ctx, &standing, &session, user).await? {
            return Ok(Err(Reason::InteractionRequired));
        }
        let asking = Asking {
            service: self,
            browser,
            client,
            user,
        };
        Ok(Ok(match question::ask_all(asking, session, None).await? {
            Asked::Settled { session, events } => self
                .finish(browser, client, &session, user, Some(sso))
                .await?
                .with_events(events),
            Asked::Ended(login) => *login,
        }))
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
