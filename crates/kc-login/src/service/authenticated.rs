use kc_authn::level::Achievement;
use kc_authn::{Failure, FlowContext};
use kc_broker::{first_login, post_login};
use kc_model::{AuthenticationFlow, AuthenticationSession, User};
use kc_oidc::logout::LoggedOut;

use crate::brokering::Brokering;
use crate::error::LoginResult;
use crate::flows::LoginFlow;
use crate::vocabulary::note;

use super::LoginService;
use super::browser::Browser;
use super::finish::with_note;
use super::identify::Identified;
use super::login::Login;

/// The login reached less than the essential level its client asked for.
pub(super) fn falls_short(session: &AuthenticationSession, achieved: &Achievement) -> bool {
    session
        .requested_level
        .is_some_and(|requested| requested.unmet_by(achieved.level))
}

impl LoginService {
    /// The user the login's own flow authenticated, unless the login falls short of the level
    /// the client asked for; records the flow's event (e.g. a registration).
    pub(super) async fn authenticated(
        &self,
        browser: Browser<'_>,
        ctx: FlowContext<'_>,
        flow: &AuthenticationFlow,
        session: AuthenticationSession,
        user: User,
    ) -> LoginResult<Result<Identified, Login>> {
        if !user.enabled {
            return self
                .fail(browser, ctx.client, session, Failure::UserDisabled)
                .await
                .map(Err);
        }
        let levels = self.levels(flow)?;
        let achieved =
            Achievement::of(&levels, ctx.request.sso.as_ref(), &session, ctx.request.now);
        if falls_short(&session, &achieved) {
            return self.unmet(browser, ctx.client, &session).await.map(Err);
        }
        let event = match LoginFlow::of(&session).event() {
            Some(kind) => Some(
                self.event(
                    browser,
                    &ctx.client.client_id,
                    kind,
                    Some(user.id),
                    None,
                    None,
                )
                .await?,
            ),
            None => None,
        };
        Ok(Ok(Identified {
            session: with_note(session, note::ACTIONS_PHASE),
            user,
            answer: None,
            events: event.into_iter().collect(),
            logged_out: LoggedOut::default(),
        }))
    }

    /// The user a brokering flow identified, once the flow's work is completed; a post broker
    /// login flow may follow the first broker login.
    pub(super) async fn brokered(
        &self,
        browser: Browser<'_>,
        ctx: FlowContext<'_>,
        session: AuthenticationSession,
        brokering: Brokering,
        user: User,
    ) -> LoginResult<Result<Identified, Login>> {
        let completed = match brokering {
            Brokering::FirstLogin(started) => {
                let first = first_login(&session).unwrap_or(*started);
                self.complete_first_login(browser, ctx.client, session, &first, user)
                    .await?
            }
            Brokering::PostLogin(_) => {
                self.complete_post_login(browser, ctx.client, session, user)
                    .await?
            }
        };
        match completed {
            Ok((session, _, events)) if post_login(&session).is_some() => Ok(
                match Box::pin(self.identify(browser, ctx, session, None)).await? {
                    Ok(identified) => Ok(Identified {
                        events: events.into_iter().chain(identified.events).collect(),
                        ..identified
                    }),
                    Err(login) => Err(login.with_events(events)),
                },
            ),
            Ok((session, user, events)) => Ok(Ok(Identified {
                session,
                user,
                answer: None,
                events,
                logged_out: LoggedOut::default(),
            })),
            Err(login) => Ok(Err(login)),
        }
    }
}
