use kc_authn::level::{Achievement, CredentialLevels, Standing};
use kc_authn::{ActionsResult, ActionsRun, AuthError, FlowContext, Form, Message, Redirect};
use kc_core::requested_scopes;
use kc_model::{AuthenticationSession, Client, User, UserSession};
use kc_oidc::logout::LoggedOut;

use crate::ending::{self, Ready};
use crate::error::LoginResult;
use crate::flows::LoginFlow;

use super::LoginService;
use super::begin::login_request;
use super::browser::Browser;
use super::events::end_sessions;
use super::identify::Identified;
use super::login::{Login, Outcome};

impl LoginService {
    /// Goes on with the login of `session`. A login that fails has undone what its steps did
    /// outside the transaction: nothing of it will commit.
    pub(crate) async fn proceed(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: AuthenticationSession,
        sso: Option<(UserSession, User)>,
        answer: Option<Form>,
    ) -> LoginResult<Login> {
        let login = Box::pin(self.proceeding(browser, client, session, sso, answer)).await;
        if login.is_err() {
            browser.compensations.run().await;
        }
        login
    }

    async fn proceeding(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: AuthenticationSession,
        sso: Option<(UserSession, User)>,
        answer: Option<Form>,
    ) -> LoginResult<Login> {
        let sso = self.usable_sso(browser, client, &session, sso).await?;
        let request = login_request(browser, sso.as_ref().map(|(session, _)| session))?;
        let scopes = requested_scopes(
            browser.tx,
            browser.realm.context(),
            client,
            session.request.scope(),
        )
        .await?;
        let flow_context = self.flow_context(browser, client, &request, &scopes);
        let Identified {
            session,
            user,
            answer,
            events: identified,
            logged_out,
        } = match Box::pin(self.identify(browser, flow_context, session, answer)).await? {
            Ok(identified) => identified,
            Err(login) => return Ok(login),
        };
        let ending = ending::of(&session);
        let (session, user, answer, recorded, signed_out) = if ending.answering(&session) {
            (session, user, answer, Vec::new(), LoggedOut::default())
        } else {
            let standing = self.standing(browser, flow_context, &session).await?;
            let user_id = user.id;
            let ActionsRun {
                result,
                events,
                ending: elsewhere,
            } = self
                .actions
                .run(flow_context, &standing, session, user, answer)
                .await?;
            let recorded = self
                .record_events(browser, client, Some(user_id), events)
                .await?;
            let signed_out = Box::pin(end_sessions(browser, elsewhere)).await?;
            match Box::pin(self.after_actions(browser, client, result)).await? {
                Ok((session, user)) => (session, user, None, recorded, signed_out),
                Err(login) => {
                    return Ok(login
                        .with_events(identified)
                        .with_events(recorded)
                        .with_logged_out(logged_out.and(signed_out)));
                }
            }
        };
        let ready = Ready {
            browser,
            client,
            session,
            user,
            sso,
            answer,
        };
        let login = Box::pin(ending.end(self, ready)).await?;
        Ok(login
            .with_events(identified)
            .with_events(recorded)
            .with_logged_out(logged_out.and(signed_out)))
    }

    /// The session and user the login goes on with once the required actions are done, else
    /// the login the browser goes on with.
    async fn after_actions(
        &self,
        browser: Browser<'_>,
        client: &Client,
        result: ActionsResult,
    ) -> LoginResult<Result<(AuthenticationSession, User), Login>> {
        Ok(match result {
            ActionsResult::Done { session, user } => Ok((session, user)),
            ActionsResult::Challenge {
                session,
                page,
                notifications,
            } => Err(self
                .show(browser, client, session, page, notifications)
                .await?),
            ActionsResult::Failed { session, failure } => {
                Err(self.fail(browser, client, session, failure).await?)
            }
            ActionsResult::Redirect {
                session,
                redirect: Redirect::IdentityProvider(alias),
            } => Err(Box::pin(self.redirect_to_provider(browser, client, session, &alias)).await?),
            ActionsResult::Redirect { .. } => {
                Err(Login::shown(Outcome::Error(Message::AuthenticationFailed)))
            }
            ActionsResult::Ended {
                session,
                user,
                message,
            } => Err(self
                .end_signed_out(browser, client, &session, &user, message)
                .await?),
        })
    }

    /// What the login proved: the level it reached in the client's browser flow, and the
    /// levels that flow checks credentials at.
    pub(super) async fn standing(
        &self,
        browser: Browser<'_>,
        ctx: FlowContext<'_>,
        session: &AuthenticationSession,
    ) -> LoginResult<Standing> {
        let flow = self.flow(browser, ctx.client, LoginFlow::Browser).await?;
        let levels = self.levels(&flow)?;
        let credentials =
            CredentialLevels::of(&flow, self.engine.registry()).map_err(AuthError::from)?;
        Ok(Standing {
            reached: Achievement::of(&levels, ctx.request.sso.as_ref(), session, ctx.request.now)
                .level,
            credentials,
        })
    }

    /// Ends a login whose user is gone: drops the authentication session and the user's
    /// sessions, and tells the browser `message`, linking to the client's home page.
    async fn end_signed_out(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: &AuthenticationSession,
        user: &User,
        message: Message,
    ) -> LoginResult<Login> {
        let realm = browser.realm.context();
        browser
            .tx
            .authentication_sessions()
            .delete(realm, session.id)
            .await?;
        browser
            .tx
            .user_sessions()
            .delete_for_user(realm, user.id, None)
            .await?;
        Ok(Login::shown(Outcome::Info {
            message,
            link: client.root_url.clone(),
        }))
    }
}
