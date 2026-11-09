use kc_authn::{FlowContext, FlowResult, Form, Message, Redirect, Run};
use kc_core::Dispatch;
use kc_model::{AuthenticationSession, User, UserSession};
use kc_oidc::logout::LoggedOut;

use crate::brokering::Brokering;
use crate::error::LoginResult;
use crate::flows::LoginFlow;
use crate::identity::SsoSecret;
use crate::vocabulary::note;

use super::LoginService;
use super::browser::{Browser, Identity};
use super::events::end_sessions;
use super::login::{Login, Outcome};

/// The single sign-on cookie of the browser signed in with `user_session`: carrying `secret`
/// for a new session, else the browser's own.
pub(super) fn identity_of(
    browser: Browser<'_>,
    user_session: &UserSession,
    secret: &SsoSecret,
) -> Option<Identity> {
    secret
        .cookie(user_session, browser.identity)
        .map(|cookie| Identity {
            value: cookie.value(),
            expires_at: user_session.expires_at,
            persistent: user_session.remember_me,
        })
}

/// A session whose user is known, the answer still to process, and the event of identifying
/// the user.
pub(super) struct Identified {
    pub(super) session: AuthenticationSession,
    pub(super) user: User,
    pub(super) answer: Option<Form>,
    pub(super) events: Vec<Dispatch>,
    /// Sessions the flow ended.
    pub(super) logged_out: LoggedOut,
}

impl LoginService {
    /// The user the session identified: in the required actions phase the one it names, else
    /// the one its flow identifies; otherwise the login the browser goes on with.
    pub(super) async fn identify(
        &self,
        browser: Browser<'_>,
        ctx: FlowContext<'_>,
        session: AuthenticationSession,
        answer: Option<Form>,
    ) -> LoginResult<Result<Identified, Login>> {
        let context = browser.realm.context();
        if session.notes.contains_key(note::ACTIONS_PHASE) {
            let user = match session.user_id {
                Some(id) => browser.tx.users().get(context, id).await?,
                None => None,
            };
            return Ok(match user.filter(|user| user.enabled) {
                Some(user) => Ok(Identified {
                    session,
                    user,
                    answer,
                    events: Vec::new(),
                    logged_out: LoggedOut::default(),
                }),
                None => Err(Login::shown(Outcome::Error(Message::SessionExpired))),
            });
        }
        let login_flow = LoginFlow::of(&session);
        let brokering = Brokering::of(&session);
        let flow = match &brokering {
            Some(Brokering::FirstLogin(first)) => {
                self.first_broker_login_flow(browser, &first.identity.provider)
                    .await?
            }
            Some(Brokering::PostLogin(provider)) => {
                self.post_broker_login_flow(browser, provider).await?
            }
            None => self.flow(browser, ctx.client, login_flow).await?,
        };
        let Run {
            session,
            result,
            notifications,
            events,
            ending,
            another_way,
            rejected,
        } = match brokering {
            Some(Brokering::PostLogin(_)) => {
                self.engine.confirm(ctx, &flow, session, answer).await?
            }
            _ => self.engine.run(ctx, &flow, session, answer).await?,
        };
        let recorded = self
            .record_events(browser, ctx.client, session.user_id, events)
            .await?;
        let ended = end_sessions(browser, ending).await?;
        let identified = async {
            match (result, brokering) {
                (FlowResult::Authenticated(user), Some(brokering)) => {
                    Box::pin(self.brokered(browser, ctx, session, brokering, user)).await
                }
                (FlowResult::Authenticated(user), None) => {
                    self.authenticated(browser, ctx, &flow, session, user).await
                }
                (FlowResult::Challenge(page), _) => self
                    .show_rejecting(browser, ctx.client, session, page, notifications, rejected)
                    .await
                    .map(|login| login.offering_another_way(another_way))
                    .map(Err),
                (FlowResult::Redirect(Redirect::IdentityProvider(alias)), _) => {
                    Box::pin(self.redirect_to_provider(browser, ctx.client, session, &alias))
                        .await
                        .map(Err)
                }
                (FlowResult::Redirect(_), _) => Ok(Err(Login::shown(Outcome::Error(
                    Message::AuthenticationFailed,
                )))),
                (FlowResult::Failed(failure), _) => self
                    .fail(browser, ctx.client, session, failure)
                    .await
                    .map(Err),
            }
        }
        .await?;
        Ok(match identified {
            Ok(identified) => Ok(Identified {
                events: recorded.into_iter().chain(identified.events).collect(),
                logged_out: ended.and(identified.logged_out),
                ..identified
            }),
            Err(login) => Err(login.with_events(recorded).with_logged_out(ended)),
        })
    }
}
