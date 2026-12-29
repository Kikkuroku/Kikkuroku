use futures::{StreamExt, TryStreamExt, stream};
use kc_authn::ActionEvent;
use kc_authn::vocabulary::event_detail as authn_detail;
use kc_core::Dispatch;
use kc_model::{
    Client, ClientIdentifier, Email, EventId, EventKind, LoginEvent, OrganizationId, User, UserId,
    UserSession, UserSessionId,
};
use kc_oidc::MapperRegistry;
use kc_oidc::impersonation::Impersonator;
use kc_oidc::logout::{LoggedOut, log_out_session};

use crate::error::LoginResult;
use crate::logout;
use crate::vocabulary::event_detail;

use super::LoginService;
use super::browser::Browser;

/// An event of `kind` in the request's realm, for `client`, from the browser's address.
fn login_event(
    browser: Browser<'_>,
    client: &ClientIdentifier,
    kind: EventKind,
    user: Option<UserId>,
    session: Option<UserSessionId>,
) -> LoginEvent {
    let event = LoginEvent::new(
        EventId::generate(),
        browser.realm.context(),
        kind,
        browser.issuer.now,
    )
    .for_client(client.clone());
    let event = user.into_iter().fold(event, LoginEvent::for_user);
    let event = session.into_iter().fold(event, LoginEvent::in_session);
    browser
        .ip_address
        .into_iter()
        .fold(event, LoginEvent::from_ip)
}

/// Ends the sessions the flow's steps asked to end, e.g. to keep within a session limit.
pub(crate) async fn end_sessions(
    browser: Browser<'_>,
    sessions: Vec<UserSessionId>,
) -> LoginResult<LoggedOut> {
    let registry = MapperRegistry::default();
    let ctx = logout::endpoint(browser, &registry);
    let ctx = &ctx;
    Ok(stream::iter(sessions)
        .then(|session| log_out_session(ctx, session))
        .try_fold(LoggedOut::default(), |all, ended| async move {
            Ok(all.and(ended))
        })
        .await?)
}

impl LoginService {
    /// Stores `events` of `user` at `client`, e.g. those of the required actions they completed,
    /// within the request's transaction.
    pub(crate) async fn record_events(
        &self,
        browser: Browser<'_>,
        client: &Client,
        user: Option<UserId>,
        events: Vec<ActionEvent>,
    ) -> LoginResult<Vec<Dispatch>> {
        let recorded = stream::iter(events).then(|action| {
            let event = LoginEvent::new(
                EventId::generate(),
                browser.realm.context(),
                action.kind,
                browser.issuer.now,
            )
            .for_client(client.client_id.clone());
            let event = action
                .user
                .or(user)
                .into_iter()
                .fold(event, LoginEvent::for_user);
            let event = browser
                .ip_address
                .into_iter()
                .fold(event, LoginEvent::from_ip);
            let event = action
                .details
                .into_iter()
                .fold(event, |event, (key, value)| event.with_detail(key, value));
            let event = action.error.into_iter().fold(event, LoginEvent::failed);
            self.events.record_login(browser.tx, browser.realm, event)
        });
        Ok(recorded.try_collect().await?)
    }

    /// Stores a `kind` event for `client` and `user` within the request's transaction.
    pub(crate) async fn event(
        &self,
        browser: Browser<'_>,
        client: &ClientIdentifier,
        kind: EventKind,
        user: Option<UserId>,
        session: Option<UserSessionId>,
        error: Option<&str>,
    ) -> LoginResult<Dispatch> {
        let event = login_event(browser, client, kind, user, session);
        let event = error.into_iter().fold(event, LoginEvent::failed);
        Ok(self
            .events
            .record_login(browser.tx, browser.realm, event)
            .await?)
    }

    /// Records that `claimant` lost the e-mail address they held unverified to someone who
    /// proved it theirs.
    pub(crate) async fn released(
        &self,
        browser: Browser<'_>,
        client: &ClientIdentifier,
        claimant: &User,
    ) -> LoginResult<Dispatch> {
        let previous = claimant.email_address().map(Email::as_str);
        let event = login_event(
            browser,
            client,
            EventKind::UpdateEmail,
            Some(claimant.id),
            None,
        )
        .with_detail(
            authn_detail::REASON,
            authn_detail::UNVERIFIED_CLAIM_RELEASED,
        );
        let event = previous.into_iter().fold(event, |event, address| {
            event.with_detail(authn_detail::PREVIOUS_EMAIL, address)
        });
        Ok(self
            .events
            .record_login(browser.tx, browser.realm, event)
            .await?)
    }

    /// Records that `impersonator` opened `session` of `user` at `client`.
    pub(crate) async fn impersonated(
        &self,
        browser: Browser<'_>,
        client: &ClientIdentifier,
        session: &UserSession,
        impersonator: &Impersonator,
    ) -> LoginResult<Dispatch> {
        let event = login_event(
            browser,
            client,
            EventKind::Impersonate,
            Some(session.user_id),
            Some(session.id),
        );
        let home = &impersonator.home;
        let event = [
            (event_detail::IMPERSONATOR, impersonator.sub.to_string()),
            (
                event_detail::IMPERSONATOR_USERNAME,
                impersonator.username.to_string(),
            ),
            (event_detail::IMPERSONATOR_TENANT, home.tenant.to_string()),
            (event_detail::IMPERSONATOR_REALM, home.realm.to_string()),
        ]
        .into_iter()
        .fold(event, |event, (name, value)| event.with_detail(name, value));
        Ok(self
            .events
            .record_login(browser.tx, browser.realm, event)
            .await?)
    }

    /// Records `join_organization` for each of `organizations`.
    pub(crate) async fn joined(
        &self,
        browser: Browser<'_>,
        client: &ClientIdentifier,
        user: UserId,
        session: Option<UserSessionId>,
        organizations: &[OrganizationId],
    ) -> LoginResult<Vec<Dispatch>> {
        let events = organizations.iter().map(|organization| {
            login_event(
                browser,
                client,
                EventKind::JoinOrganization,
                Some(user),
                session,
            )
            .with_detail(event_detail::ORGANIZATION, organization.to_string())
        });
        Ok(stream::iter(events)
            .then(|event| self.events.record_login(browser.tx, browser.realm, event))
            .try_collect()
            .await?)
    }

    /// A failed login event for `client`.
    pub(crate) async fn failed(
        &self,
        browser: Browser<'_>,
        client: &Client,
        user: Option<UserId>,
        error: &str,
    ) -> LoginResult<Dispatch> {
        self.event(
            browser,
            &client.client_id,
            EventKind::Login,
            user,
            None,
            Some(error),
        )
        .await
    }
}
